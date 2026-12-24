"""Network and time of the server (ADR-0029): fields, was / becomes, apply with a return, the page."""

from __future__ import annotations

import contextlib
import json
import re
import subprocess

import pytest

from console_support import add_users, csrf, login, make_client
from gw import cli_net, netapply, netconf, rootreq
from gw.netapply import Failed, Net
from gw.netconf import NetError

U1 = "11111111-1111-1111-1111-111111111111"
U2 = "22222222-2222-2222-2222-222222222222"
OLD_FILE = b"[connection]\nid=eth0\n[ipv4]\naddress1=10.0.0.5/24\n"


class FakeNet:
    """NetworkManager, hostnamectl, timedatectl and systemd of a server, as far as the product uses them."""

    def __init__(self, profiles, second=False) -> None:
        self.calls: list[list[str]] = []
        self.profiles = profiles
        profiles.mkdir(parents=True, exist_ok=True)
        base = {k: "" for k in netconf.PROPS}
        self.old = {**base, "ipv4.method": "manual", "ipv4.addresses": "10.0.0.5/24",
                    "ipv4.gateway": "10.0.0.1", "ipv4.dns": "10.0.0.1,10.0.0.2", "ipv4.dns-search": "lan",
                    "ipv4.ignore-auto-dns": "no", "ipv6.method": "auto", "ipv6.ignore-auto-dns": "no"}
        self.cons = {U1: ("802-3-ethernet", "eth0", dict(self.old))}
        if second:
            self.cons[U2] = ("802-3-ethernet", "eth1", {**base, "ipv4.method": "auto", "ipv6.method": "auto"})
        for _t, dev, _p in self.cons.values():
            (profiles / f"{dev}.nmconnection").write_bytes(OLD_FILE)
        self.files = {u: str(profiles / f"{c[1]}.nmconnection") for u, c in self.cons.items()}
        self.host, self.zone = "gw", "Europe/Berlin"
        self.live = {u: c[2]["ipv4.addresses"] or "10.9.9.9/24" for u, c in self.cons.items()}
        self.checkpoint = None  # saved properties while a checkpoint exists
        self.fail: set[str] = set()  # words of a command that fails
        self.arp_taken = False
        self.nm_down = False

    def expire(self) -> None:
        """The checkpoint's own timer."""
        if self.checkpoint is not None:
            for u, p in self.checkpoint.items():
                self.cons[u] = (*self.cons[u][:2], dict(p))
                self.live[u] = p["ipv4.addresses"] or "10.9.9.9/24"
            self.checkpoint = None

    def __call__(self, argv, **_kw):
        argv = list(argv)
        self.calls.append(argv)
        line = " ".join(argv)
        rc, out = 0, ""
        if any(w in line for w in self.fail):
            return subprocess.CompletedProcess(argv, 4, "", "claude-refused")
        tool = argv[0].rsplit("/", 1)[-1]
        if tool == "nmcli":
            if self.nm_down:
                rc = 8
            elif "UUID,TYPE,DEVICE,NAME" in line:
                out = "".join(f"{u}:{t}:{d}:{d}\n" for u, (t, d, _p) in self.cons.items()) + \
                    "33333333-3333-3333-3333-333333333333:loopback:lo:lo\n"
            elif "UUID,FILENAME" in line:
                out = "".join(f"{u}:{f}\n" for u, f in self.files.items())
            elif "device show" in line:
                for n, (u, (_t, d, p)) in enumerate(self.cons.items(), 2):
                    out += (f"GENERAL.DEVICE:{d}\nGENERAL.HWADDR:00:0C:29:00:00:0{n}\n"
                            f"GENERAL.DBUS-PATH:/org/freedesktop/NetworkManager/Devices/{n}\n"
                            f"IP4.ADDRESS[1]:{self.live[u]}\nIP4.GATEWAY:{p['ipv4.gateway']}\n"
                            + "".join(f"IP4.DNS[{k}]:{s}\n" for k, s in
                                      enumerate(p["ipv4.dns"].split(","), 1) if s)
                            + "IP6.ADDRESS[1]:fe80::1/64\nIP6.GATEWAY:\n\n")
            elif "connection show uuid" in line:
                out = "".join(f"{k}:{v}\n" for k, v in self.cons[argv[-1]][2].items())
            elif "connection modify" in line:
                uuid, pairs = argv[4], argv[5:]
                assert len(pairs) % 2 == 0
                self.cons[uuid][2].update(dict(zip(pairs[::2], pairs[1::2], strict=True)))
                (self.profiles / f"{self.cons[uuid][1]}.nmconnection").write_bytes(b"changed")
            elif "connection load" in line:
                for u, f in self.files.items():
                    if f == argv[-1] and (self.profiles / f"{self.cons[u][1]}.nmconnection"
                                          ).read_bytes() == OLD_FILE:
                        self.cons[u] = (*self.cons[u][:2], dict(self.old))
            elif "reapply" in line or "connection up" in line:
                for u, (_t, d, p) in self.cons.items():
                    if argv[-1] in (u, d):
                        self.live[u] = p["ipv4.addresses"] or "10.9.9.9/24"
        elif tool == "busctl":
            if "CheckpointCreate" in argv:
                self.checkpoint = {u: dict(c[2]) for u, c in self.cons.items()}
                out = '{"type":"o","data":["/org/freedesktop/NetworkManager/Checkpoint/1"]}'
            elif self.checkpoint is None:
                rc = 1
            elif "CheckpointRollback" in argv:
                self.expire()
            else:
                self.checkpoint = None
        elif tool == "arping":
            rc = 1 if self.arp_taken else 0
        elif tool == "hostnamectl":
            if "set-hostname" in argv:
                self.host = argv[-1]
            out = self.host + "\n"
        elif tool == "timedatectl":
            if "set-timezone" in argv:
                self.zone = argv[-1]
            elif "list-timezones" in argv:
                out = "Europe/Berlin\nEurope/Moscow\nUTC\n"
            else:
                out = f"Timezone={self.zone}\nNTP=yes\nNTPSynchronized=yes\n"
        return subprocess.CompletedProcess(argv, rc, out, "")


def static(address="10.0.0.7/24", gateway="10.0.0.1"):
    return {"method": "static", "address": address, "gateway": gateway}


def change(**v4):
    return {"ifaces": {U1: {"v4": static(**v4)}}}


@pytest.fixture
def host(tmp_path):
    return FakeNet(tmp_path / "profiles")


@pytest.fixture
def net(tmp_path, host):
    (tmp_path / "net").mkdir()
    lines: list = []
    n = Net("/opt/mkmg", run=host, audit=lambda *a: lines.append(a), net_dir=tmp_path / "net",
            profiles=tmp_path / "profiles", hostname_file=tmp_path / "hostname", lock=tmp_path / "lock")
    n.lines = lines
    return n


# --- fields ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("address, gateway", [
    ("10.0.0.5", ""), ("10.0.0.5/33", ""), ("10.0.0.0/24", ""), ("10.0.0.255/24", ""), ("127.0.0.1/8", ""),
    ("224.0.0.1/24", ""), ("169.254.1.1/16", ""), ("10.0.0.5/7", ""), ("10.0.0.5/32", ""), ("0.0.0.0/24", ""),
    ("10.0.0.5/24", "10.0.1.1"), ("10.0.0.5/24", "10.0.0.5"), ("10.0.0.5/24", "10.0.0.255"),
    ("10.0.0.5/24", "x"), ("10.0.0.5/24 ipv4.dns 1.1.1.1", ""), ("10.0.0.5/255.255.255.0", ""), ("", ""),
    ("2001:db8::5/64", ""), ("250.0.0.1/24", ""),
])
def test_wrong_ipv4_is_refused(address, gateway):
    with pytest.raises(NetError):
        netconf.clean_family(static(address, gateway), 4)


@pytest.mark.parametrize("address, gateway, ok", [
    ("2001:db8::5/64", "2001:db8::1", True), ("2001:db8::5/64", "fe80::1", True), ("2001:DB8::5/64", "", True),
    ("fe80::5/64", "", False), ("::1/64", "", False), ("ff02::1/64", "", False), ("2001:db8::5/128", "", False),
    ("2001:db8::5/64", "2001:db9::1", False), ("2001:db8::5/64", "fe80::1%eth0", False),
    ("10.0.0.5/24", "", False),
])
def test_ipv6_fields(address, gateway, ok):
    if ok:
        assert netconf.clean_family(static(address, gateway), 6)["address"] == "2001:db8::5/64"
    else:
        with pytest.raises(NetError):
            netconf.clean_family(static(address, gateway), 6)


def test_point_to_point_and_no_gateway_are_allowed():
    assert netconf.clean_family(static("10.0.0.0/31", "10.0.0.1"), 4)["gateway"] == "10.0.0.1"
    assert netconf.clean_family(static(gateway=""), 4)["gateway"] == ""
    assert netconf.clean_family({"method": "dhcp", "address": "zzz"}, 4) == {
        "method": "dhcp", "address": "", "gateway": ""}


@pytest.mark.parametrize("name", ["", "a b", "-a", "a-", "a..b", "1.2.3.4", "localhost", "x" * 64 + ".y",
                                  "a;reboot", "хост", "a\nb"])
def test_wrong_host_name(name):
    with pytest.raises(NetError):
        netconf.clean_name(name)


def test_dns_fields():
    got = netconf.clean_dns({"servers": ["2001:db8::1", " 10.0.0.1 ", "10.0.0.1", ""], "search": "Lan, a.b."})
    assert got == {"search": "lan a.b", "servers": ["10.0.0.1", "2001:db8::1"]}
    for bad in ({"servers": ["x"]}, {"servers": ["0.0.0.0"]}, {"servers": ["224.0.0.1"]}, {"servers": "x"},
                {"servers": [f"10.0.0.{n}" for n in range(1, 5)]}, {"servers": [], "search": "a b_c"},
                {"servers": [], "search": " ".join(f"d{n}" for n in range(7))}, None):
        with pytest.raises(NetError):
            netconf.clean_dns(bad)


def test_request_carries_only_known_fields():
    got = rootreq.check("net-apply", {**change(), "run": "x", "ifaces": {U1: {"v4": {**static(), "z": 1}}}})
    assert got == change()
    for bad in ({"ifaces": {"eth0; x": {}}}, {"ifaces": [1]}, {"ifaces": {U1: 1}},
                {"hostname": "a b"}):
        with pytest.raises(rootreq.RequestError):
            rootreq.check("net-apply", bad)
    assert rootreq.check("timezone", {"zone": "America/Argentina/Buenos_Aires"})
    for bad in ("../../etc/passwd", "-x", "Europe/Berlin x", "", None, "a" * 65):
        with pytest.raises(rootreq.RequestError):
            rootreq.check("timezone", {"zone": bad})


# --- the system and the plan -------------------------------------------------------------------------------
def test_read(host):
    st = netconf.read(host)
    (i,) = st["ifaces"]
    assert (i["device"], i["mac"], i["now"], i["gate"]) == ("eth0", "00:0C:29:00:00:02", ["10.0.0.5/24"],
                                                            ["10.0.0.1"])
    assert i["v4"] == static("10.0.0.5/24") and i["v6"]["method"] == "auto" and not i["why"]
    assert st["dns"]["servers"] == ["10.0.0.1", "10.0.0.2"] and st["dns"]["search"] == "lan"
    assert st["hostname"] == "gw"
    host.nm_down = True
    assert netconf.read(host) is None


def test_foreign_interfaces_are_only_shown(host):
    host.cons[U1] = ("bridge", "eth0", host.cons[U1][2])
    st = netconf.read(host)
    assert st["ifaces"][0]["why"] and st["dns"] is None
    with pytest.raises(NetError):
        netconf.plan(change(), st)
    host.cons[U1] = ("802-3-ethernet", "eth0", {**host.old, "ipv4.addresses": "10.0.0.5/24, 10.0.0.6/24"})
    assert "several" in netconf.read(host)["ifaces"][0]["why"]


def test_plan_shows_only_real_changes(host):
    st = netconf.read(host)
    assert netconf.rows_text(netconf.plan({**change(), "hostname": "gw"}, st)) == [
        {"what": "IPv4 (eth0)", "old": "10.0.0.5/24, gateway 10.0.0.1", "new": "10.0.0.7/24, gateway 10.0.0.1"}]
    with pytest.raises(NetError, match="nothing"):
        netconf.plan({"ifaces": {U1: {"v4": static("10.0.0.5/24")}}}, st)


def test_plan_refuses_what_cannot_work(tmp_path):
    st = netconf.read(FakeNet(tmp_path / "p", second=True))
    with pytest.raises(NetError, match="eth0, eth1"):
        netconf.plan({"ifaces": {U2: {"v4": static("10.1.0.5/24", "10.1.0.1")}}}, st)
    with pytest.raises(NetError, match="same address"):
        netconf.plan({"ifaces": {U2: {"v4": static("10.0.0.5/25", "")}}}, st)
    off = {"method": "off", "address": "", "gateway": ""}
    with pytest.raises(NetError, match="at least one DNS"):
        netconf.plan({"ifaces": {U1: {"v6": off}}, "dns": {"servers": [], "search": ""}}, st)
    with pytest.raises(NetError, match="IPv6 is off"):
        netconf.plan({"ifaces": {U1: {"v6": off}}, "dns": {"servers": ["2001:db8::1"], "search": ""}}, st)


def test_modify_args(host):
    st = netconf.read(host)
    assert netconf.modify_args(U1, change(), st) == [
        "ipv4.addresses", "10.0.0.7/24", "ipv4.gateway", "10.0.0.1", "ipv4.method", "manual"]
    dhcp = {"ifaces": {U1: {"v4": {"method": "dhcp", "address": "", "gateway": ""}}}}
    assert netconf.modify_args(U1, dhcp, st) == ["ipv4.gateway", "", "ipv4.addresses", "", "ipv4.method", "auto"]
    dns = {"dns": {"servers": ["10.0.0.9", "2001:db8::1"], "search": "a b"}}
    assert netconf.modify_args(U1, dns, st) == [
        "ipv4.dns", "10.0.0.9", "ipv4.dns-search", "a,b", "ipv4.ignore-auto-dns", "yes",
        "ipv6.dns", "2001:db8::1", "ipv6.dns-search", "a,b", "ipv6.ignore-auto-dns", "yes"]
    assert netconf.modify_args(U2, change(), st) == []
    off = {"ifaces": {U1: {"v6": {"method": "off", "address": "", "gateway": ""}}}}
    assert netconf.modify_args(U1, off, st)[-8:] == [
        "ipv6.method", "disabled", "ipv6.dns", "", "ipv6.dns-search", "", "ipv6.ignore-auto-dns", "no"]


# --- apply, keep, return -----------------------------------------------------------------------------------
def test_apply_then_keep(net, host):
    net.apply({**change(), "hostname": "mail.example.local"}, "web:claude-admin")
    assert host.live[U1] == "10.0.0.7/24" and host.host == "mail.example.local"
    assert netconf.public_state(net.dir)["phase"] == "pending"
    assert "content" not in json.dumps(netconf.public_state(net.dir))
    order = [next(n for n, c in enumerate(host.calls) if w in " ".join(c))
             for w in ("arping", "systemd-run", "CheckpointCreate", "connection modify", "reapply")]
    assert order == sorted(order)
    timer = next(c for c in host.calls if c[0].endswith("systemd-run"))
    assert "--on-active=185" in timer and timer[-4:-1] == ["net", "settle", "--id"]
    with pytest.raises(NetError):
        net.keep("web:claude-admin", "0" * 16)  # a page of another change
    text, mail = net.keep("web:claude-admin", net.pending()["id"])
    assert mail and not (net.dir / netapply.PENDING).exists() and host.checkpoint is None
    assert netconf.public_state(net.dir)["phase"] == "kept"
    assert net.settle(timer[-1]) == "nothing waits" and host.live[U1] == "10.0.0.7/24"
    assert [x[1] for x in net.lines] == ["network.set", "network.keep"]
    assert net.lines[0][0] == "web:claude-admin" and "IPv4 (eth0): 10.0.0.5/24, gateway 10.0.0.1" in net.lines[0][2]


def test_address_change_alone_leaves_the_mail_files(net):
    net.apply(change(), "a")
    assert net.keep("a", net.pending()["id"])[1] is False


def test_not_confirmed_returns(net, host):
    net.apply({**change(), "hostname": "mail.example.local"}, "a")
    host.expire()  # NetworkManager was first; the host name is ours to return
    change_id = netconf.public_state(net.dir)["id"]
    assert net.settle("other") == "nothing waits" and host.host == "mail.example.local"
    net.settle(change_id)
    assert (host.live[U1], host.host) == ("10.0.0.5/24", "gw")
    st = netconf.public_state(net.dir)
    assert (st["phase"], st["reason"]) == ("returned", "timeout") and net.pending() is None
    assert net.lines[-1][:2] == ("root", "network.return.timeout")


def test_return_without_the_checkpoint_uses_the_saved_profile(net, host):
    """NetworkManager was restarted: its checkpoint is lost, the new settings are still in force."""
    net.apply(change(), "a")
    host.checkpoint = None
    net.settle(netconf.public_state(net.dir)["id"])
    assert host.cons[U1][2] == host.old and host.live[U1] == "10.0.0.5/24"
    assert (host.profiles / "eth0.nmconnection").read_bytes() == OLD_FILE


def test_keep_too_late(net, host):
    net.apply(change(), "a")
    host.expire()
    with pytest.raises(NetError, match="Too late"):
        net.keep("a", net.pending()["id"])
    assert netconf.public_state(net.dir)["phase"] == "returned" and net.pending() is None


def test_return_by_hand(net, host):
    net.apply(change(), "a")
    net.revert("web:claude-admin")
    assert host.live[U1] == "10.0.0.5/24"
    assert net.lines[-1][:2] == ("web:claude-admin", "network.return.manual")
    with pytest.raises(NetError):
        net.keep("a", timer_call(host)[-1])


@pytest.mark.parametrize("word", ["connection modify", "reapply|connection up", "set-hostname mail", "CheckpointCreate"])
def test_failure_in_the_middle_returns_everything(net, host, word):
    host.fail = set(word.split("|"))
    if word.startswith("reapply"):  # neither way of bringing it up works; the checkpoint still goes back
        with pytest.raises(Failed):
            net.apply({**change(), "hostname": "mail.example.local"}, "a")
    else:
        with pytest.raises(Failed, match="previous settings are back"):
            net.apply({**change(), "hostname": "mail.example.local"}, "a")
        assert netconf.public_state(net.dir)["reason"] == "failed"
    assert host.cons[U1][2] == host.old and host.live[U1] == "10.0.0.5/24" and host.host == "gw"
    assert net.pending() is None
    assert [x[:2] for x in net.lines] == [("a", "network.return.failed")]


def test_return_that_fails_inside_apply_is_known_to_the_console(net, host):
    """The new settings are half in force and cannot be taken back yet: the banner and the timer stay."""
    host.fail = {"reapply", "connection up", "CheckpointRollback", "connection load"}
    with pytest.raises(Failed, match="not fully back"):
        net.apply(change(), "a")
    assert netconf.public_state(net.dir)["phase"] == "returning" and net.pending() is not None
    with pytest.raises(NetError):
        net.keep("a", net.pending()["id"])
    assert not any("stop" in c for c in host.calls[host.calls.index(timer_call(host)):])
    host.fail = set()
    net.settle(net.pending()["id"])
    assert host.live[U1] == "10.0.0.5/24"


def timer_call(host):
    return next(c for c in host.calls if c[0].endswith("systemd-run"))


def test_timer_repeats_until_the_return_succeeds(net, host):
    net.apply(change(), "a")
    assert "--on-unit-inactive=30" in timer_call(host)
    host.checkpoint, host.fail = None, {"connection load"}
    change_id = net.pending()["id"]
    n = len(host.calls)
    for _ in range(3):
        with pytest.raises(Failed):
            net.settle(change_id)
    assert not any("stop" in c for c in host.calls[n:])
    assert [x[1] for x in net.lines] == ["network.set", "network.return.error"]  # one line for all tries
    host.fail = set()
    net.settle(change_id)
    assert "stop" in host.calls[-1]
    assert net.lines[-1][1] == "network.return.timeout"


@pytest.mark.parametrize("act", ["keep", "revert"])
def test_stop_between_the_two_files_leaves_no_dead_banner(net, act, monkeypatch):
    net.apply(change(), "a")

    def stop():
        raise OSError("claude: power cut")

    monkeypatch.setattr(net, "_done", stop)
    with pytest.raises(OSError):
        net.keep("a", net.pending()["id"]) if act == "keep" else net.revert("a")
    assert netconf.public_state(net.dir)["phase"] != "pending"
    monkeypatch.undo()
    assert net.settle(net.pending()["id"]) and net.pending() is None


def test_change_is_known_before_anything_is_touched(net, host):
    """A process killed in the middle: root and the console both know that a change waits."""
    seen = []
    real = host.__call__

    def watch(argv, **kw):
        if "CheckpointCreate" in argv:
            seen.append((net.pending() is not None, netconf.public_state(net.dir).get("phase")))
        return real(argv, **kw)

    net.run = watch
    net.apply(change(), "a")
    assert seen == [(True, "applying")]


def test_keep_before_the_change_is_in_force_confirms_nothing(net, host, monkeypatch):
    """Root itself refuses: the new address has not been tried by anybody."""
    real, tried = host.__call__, []

    def watch(argv, **kw):
        if "modify" in argv:
            with monkeypatch.context() as m:  # the lock would wait for ourselves: here only `ready` is checked
                m.setattr(net, "_lock", contextlib.nullcontext)
                with pytest.raises(NetError):
                    net.keep("a", net.pending()["id"])
            tried.append(1)
        return real(argv, **kw)

    net.run = watch
    net.apply(change(), "a")
    assert tried and net.pending()["ready"] and host.checkpoint is not None


def test_a_return_that_fails_keeps_waiting(net, host):
    net.apply(change(), "a")
    host.checkpoint, host.fail = None, {"connection load"}
    change_id = netconf.public_state(net.dir)["id"]
    with pytest.raises(Failed):
        net.settle(change_id)
    assert net.pending() is not None
    with pytest.raises(NetError):  # half returned: there is nothing whole to confirm
        net.keep("a", change_id)
    host.fail = set()
    net.revert("a")
    assert host.live[U1] == "10.0.0.5/24"


def test_taken_address_and_no_timer_change_nothing(net, host):
    host.arp_taken = True
    with pytest.raises(NetError, match=r"10\.0\.0\.7 is already used"):
        net.apply(change(), "a")
    host.arp_taken, host.fail = False, {"systemd-run"}
    with pytest.raises(Failed):
        net.apply(change(), "a")
    assert not any("modify" in c for c in host.calls) and net.pending() is None


def test_own_address_with_another_mask_is_not_taken(net, host):
    host.arp_taken = True
    net.apply(change(address="10.0.0.5/25"), "a")
    assert host.live[U1] == "10.0.0.5/25"


def test_second_change_waits_for_the_first(net):
    net.apply(change(), "a")
    with pytest.raises(NetError, match="already waits"):
        net.apply(change(address="10.0.0.8/24"), "a")


def test_reboot_before_keep(net, host, tmp_path):
    assert net.boot() is False
    net.apply({**change(), "hostname": "mail.example.local"}, "a")
    n = len(host.calls)
    assert net.boot() is True
    assert not any("nmcli" in c[0] or "hostnamectl" in c[0] for c in host.calls[n:])  # neither runs yet
    assert (host.profiles / "eth0.nmconnection").read_bytes() == OLD_FILE
    assert (tmp_path / "hostname").read_text() == "gw\n"
    assert net.pending() is None and netconf.public_state(net.dir)["reason"] == "reboot"
    net.audit_boot()
    assert net.lines[-1][:2] == ("root", "network.return.reboot")
    assert net.audit_boot() == "nothing to record"


def test_audit_failure_does_not_stop_the_network(net, host):
    def broken(*_a):
        raise RuntimeError

    net.audit = broken
    net.apply(change(), "a")
    net.settle(netconf.public_state(net.dir)["id"])
    assert host.live[U1] == "10.0.0.5/24"


def test_root_handlers_and_requests(net, host, tmp_path):
    data = str(tmp_path / "data")
    rid = rootreq.submit(data, "net-apply", change(), "web:claude-admin")
    late = rootreq.submit(data, "timezone", {"zone": "Europe/Moscow"}, "web:claude-admin")
    rootreq.submit_root(data, "net-audit")
    assert rootreq.run_all(data, "/opt/mkmg", run=host, special=cli_net.handlers(data, lambda: net), net=True) == 3
    assert rootreq.result(data, rid)["rc"] == 0 and rootreq.result(data, late)["rc"] == 0
    assert host.zone == "Europe/Moscow"
    assert {x[0] for x in net.lines} == {"web:claude-admin"}
    assert ("web:claude-admin", "time.zone", "Europe/Berlin", "Europe/Moscow") in net.lines


# --- the page ----------------------------------------------------------------------------------------------
@pytest.fixture
def console(engine, session, vault, tmp_path, net, host):
    add_users(session)
    client, fake = make_client(engine, vault, tmp_path, net_dir=net.dir, dns_probe=lambda s: s != "10.0.0.66")
    client.app.state.web.run = host
    login(client, "claude-admin")

    def post(follow=True, **data):
        return client.post("/config/network", data={"csrf": csrf(client), **data}, follow_redirects=follow)

    def root():
        return rootreq.run_all(str(tmp_path / "data"), "/opt/mkmg", run=host,
                               special=cli_net.handlers(str(tmp_path / "data"), lambda: net), net=True)

    client.act, client.root = post, root
    return client


def iface(address="10.0.0.7/24", gateway="10.0.0.1", **kw):
    return {"action": "iface", "uuid": U1, "v4.method": "static", "v4.address": address,
            "v4.gateway": gateway, "v6.method": "auto", **kw}


def test_page_shows_the_system(console):
    page = console.get("/config", follow_redirects=True)
    assert page.url.path == "/config/network"
    for text in ("10.0.0.5/24", "10.0.0.2", "Europe/Berlin", "synchronized", "00:0C:29:00:00:02"):
        assert text in page.text
    assert "Changes not applied yet" not in page.text


def test_draft_apply_keep(console, host):
    page = console.act(**iface()).text
    assert "10.0.0.7/24, gateway 10.0.0.1" in page and "port forwarding" in page
    assert host.live[U1] == "10.0.0.5/24"  # only a draft
    page = console.act(action="apply").text
    assert 'href="https://testserver/config/network"' not in page
    assert "https://10.0.0.7/config/network" in page and "data-net-wait" in page
    assert console.get("/config/network/state").json() == {"wait": True, "pending": ""}
    console.root()
    state = console.get("/config/network/state").json()
    assert not state["wait"] and state["pending"]
    page = console.get("/dashboard").text  # asked on every page
    assert "data-net-pending" in page and 'value="keep"' in page
    console.act(action="keep")  # without the id of the change shown
    console.act(action="keep", id="0" * 16)
    assert console.root() == 0
    page = console.get("/config/network").text
    assert "Changes not applied yet" not in page and 'data-open="dns"' not in page
    console.act(action="keep", id=state["pending"])
    console.root()
    page = console.get("/config/network").text
    assert "data-net-pending" not in page and "confirmed, in force" in page and "nothing to apply" not in page and "10.0.0.7/24" in page


@pytest.mark.parametrize("action, address", [("keep", "10.0.0.7/24"), ("revert", "10.0.0.5/24")])
def test_first_press_on_another_page_counts(console, host, tmp_path, action, address):
    """The network page was not opened after the change: its answer is still unread."""
    console.act(**iface())
    console.act(action="apply")
    console.root()
    assert "data-net-pending" in console.get("/dashboard").text
    console.act(action=action, id=console.get("/config/network/state").json()["pending"])
    assert console.root() == 1
    assert host.live[U1] == address and "data-net-pending" not in console.get("/dashboard").text
    draft = tmp_path / "data" / "net-draft.json"
    assert json.loads(draft.read_text())["args"] == {}  # the decided change is not offered again
    # and the next edit counts at once, although nobody has read the answer
    page = console.act(**iface("10.0.0.8/24")).text
    assert "10.0.0.8/24, gateway 10.0.0.1" in page and "Changes not applied yet" in page


def test_no_keep_button_while_the_change_is_being_made(console, net):
    state = {"phase": "applying", "id": "a" * 16, "deadline": "2099-01-01T00:00:00+00:00", "rows": []}
    for phase in ("applying", "returning"):
        (net.dir / netconf.STATE).write_text(json.dumps({**state, "phase": phase}))
        page = console.get("/dashboard").text
        assert "is being changed" in page and 'value="keep"' not in page and 'value="revert"' in page
        assert console.get("/config/network/state").json()["pending"] == ""
        console.act(action="keep", id="a" * 16)
        assert console.root() == 0


def test_discard_takes_back_a_request_nobody_started(console, host, monkeypatch):
    from gw.web import pages_network

    console.act(**iface())
    console.act(action="apply")
    monkeypatch.setattr(pages_network, "SLOW_ANSWER", -1)
    console.act(action="discard")
    assert console.root() == 0 and host.live[U1] == "10.0.0.5/24"


def test_network_has_its_own_queue(tmp_path, net, host):
    data = str(tmp_path / "data")
    rootreq.submit(data, "model-train", {}, "a")
    rid = rootreq.submit(data, "net-apply", {**change(), "hostname": "mail.example.local"}, "a")
    special = cli_net.handlers(data, lambda: net)
    assert rootreq.run_all(data, "/opt/mkmg", run=host, special=special, net=True) == 1
    assert rootreq.result(data, rid)["rc"] == 0
    with pytest.raises(rootreq.RequestError):
        rootreq.submit(data, "net-keep", {}, "a")
    rootreq.submit(data, "net-keep", {"id": net.pending()["id"]}, "a")
    rootreq.run_all(data, "/opt/mkmg", run=host, special=special, net=True)
    kinds = [json.loads(p.read_text())["kind"] for p in (tmp_path / "data" / "requests").glob("*.json")]
    assert sorted(kinds) == ["apply", "model-train"]  # the mail services follow in the other queue
    wrong = rootreq.dirs(data)[0] / f"{rid}.json"
    wrong.write_text(json.dumps({"id": rid, "kind": "net-revert", "args": {}}))
    rootreq.run_all(data, "/opt/mkmg", run=host, special=special)
    assert rootreq.result(data, rid)["state"] == "rejected"


def test_reboot_in_the_middle_does_not_apply_again(tmp_path, net, host):
    """Found by a real reboot: the request was still queued when the server went down, so it ran after the return."""
    data = str(tmp_path / "data")
    rootreq.submit(data, "net-apply", change(), "a")

    class PowerCut(BaseException):
        pass

    def cut(args):
        net.apply({k: v for k, v in args.items() if k != "actor"}, "a")
        raise PowerCut

    with pytest.raises(PowerCut):
        rootreq.run_all(data, "/opt/mkmg", run=host, special={"net-apply": cut}, net=True)
    assert net.boot() is True
    assert rootreq.run_all(data, "/opt/mkmg", run=host, special=cli_net.handlers(data, lambda: net), net=True) == 0
    assert net.pending() is None


def test_unexpected_error_does_not_stop_the_queue(tmp_path, net, host):
    net.boot, net.audit = None, None
    (net.dir / netapply.UNAUDITED).write_text(json.dumps({"rows": []}))

    def down(*_a):
        raise RuntimeError("claude: no database")

    net.audit = down
    data = str(tmp_path / "data")
    (tmp_path / "data" / "requests-net").mkdir(parents=True)
    rootreq.submit_root(data, "net-audit")
    assert rootreq.run_all(data, "/opt/mkmg", run=host, special=cli_net.handlers(data, lambda: net), net=True) == 1
    assert not list((tmp_path / "data" / "requests-net").glob("*.json"))
    assert (net.dir / netapply.UNAUDITED).exists()  # still owed


def test_draft_can_be_dropped_and_same_value_leaves_it(console):
    console.act(**iface())
    assert "Changes not applied yet" not in console.act(action="discard").text
    console.act(**iface())
    assert "Changes not applied yet" not in console.act(**iface("10.0.0.5/24")).text


def test_wrong_field_reopens_the_window(console):
    r = console.act(**iface("10.0.0.7"))
    assert r.status_code == 400 and 'value="10.0.0.7"' in r.text
    assert re.search(rf'<div class="modal-overlay" data-dialog="iface-{U1}"', r.text)
    assert "Changes not applied yet" not in console.get("/config/network").text


def test_silent_dns_is_a_warning_not_a_refusal(console, host):
    page = console.act(action="dns", dns1="10.0.0.66", dns2="10.0.0.1", search="lan").text
    assert "The DNS server 10.0.0.66 does not answer" in page and "10.0.0.1 does not" not in page
    console.act(action="apply")
    console.root()
    assert host.cons[U1][2]["ipv4.dns"] == "10.0.0.66,10.0.0.1"


def test_short_host_name_needs_the_mail_name(console, session):
    from gw.settings import SettingsService

    assert console.act(action="hostname", hostname="short").status_code == 400
    SettingsService(session).set("mail.hostname", "mail.example.local", "test")
    assert console.act(action="hostname", hostname="short").status_code == 200


def test_refusal_of_root_is_shown_and_the_draft_stays(console, host):
    host.arp_taken = True
    console.act(**iface())
    console.act(action="apply")
    console.root()
    page = console.get("/config/network").text
    assert "The address 10.0.0.7 is already used by another machine." in page
    assert "Changes not applied yet" in page
    from gw.web.pages_network import refusal

    assert refusal("The address 10.0.0.7 is already used by another machine.", "ru") == \
        "Адрес 10.0.0.7 уже занят другой машиной."
    assert refusal("nmcli said no\n" + netapply.BACK, "ru") == "nmcli said no\nПрежние настройки возвращены."


def test_time_zone(console, host):
    assert console.act(action="time", zone="../x").status_code == 400
    console.act(action="time", zone="Europe/Moscow")
    console.root()
    assert host.zone == "Europe/Moscow" and "Europe/Moscow" in console.get("/config/network").text


def test_nothing_is_sent_twice_while_waiting(console, tmp_path):
    console.act(**iface())
    console.act(action="apply")
    console.act(action="apply")
    console.act(**iface("10.0.0.9/24"))
    assert console.root() == 1


def test_other_roles_look_but_do_not_touch(console, engine):
    console.act(**iface())
    console.act(action="apply")
    console.root()
    for name in ("claude-audit", "claude-helpdesk"):
        console.cookies.clear()
        login(console, name)
        page = console.get("/config/network")
        assert page.status_code == 200 and "data-net-pending" in page.text
        assert 'value="keep"' not in page.text and "data-open=" not in page.text
        for action in ("keep", "revert", "apply", "time", "iface", "discard"):
            assert console.act(action=action).status_code == 403
    console.cookies.clear()
    login(console, "claude-qmanager")
    assert console.get("/config/network").status_code == 403
    assert console.get("/config/network/state").status_code == 403


def test_page_without_networkmanager(console, host):
    host.nm_down = True
    page = console.get("/config/network")
    assert page.status_code == 200 and "NetworkManager does not answer" in page.text
    assert "data-open=" not in page.text
    assert console.act(**iface()).status_code == 400


def test_audit_add_writes_only_server_actions(engine, session, monkeypatch, capsys):
    import io

    from sqlalchemy import select

    from gw import db
    from gw.db.models import Audit

    monkeypatch.setattr(db, "make_engine", lambda _url: engine)
    cfg = type("C", (), {"database_url": ""})()
    for action, rc in (("network.keep", 0), ("rule.set", 2)):
        line = json.dumps({"actor": "web:claude-admin", "action": action, "old": None, "new": ["IPv4: x"]})
        monkeypatch.setattr("sys.stdin", io.StringIO(line))
        assert cli_net.cmd_audit_add(cfg, None) == rc
    assert [a.action for a in session.scalars(select(Audit))] == ["network.keep"]
