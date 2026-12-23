"""ADR-0032: every port of the gateway is set in the web; a wrong console port returns by itself."""

from __future__ import annotations

import json
import subprocess

import pytest
from sqlalchemy import select

from console_support import add_users, csrf, login, make_client
from gw import cli_net, config, consoleport, rootreq
from gw.consoleport import ConsolePort
from gw.db.models import Audit
from gw.mail import firewall, policy, postfix, selinux_ports
from gw.netapply import Failed
from gw.netconf import NetError
from gw.settings import SettingError, SettingsService


def render(svc):
    return postfix.render(postfix.MailSettings.from_service(svc), "gw.example.local")


# --- Postfix
def test_ports_come_from_the_settings(session):
    svc = SettingsService(session)
    for key, value in (("mail.port_in", 2025), ("mail.port_out", 587), ("learn.enabled", "on"),
                       ("learn.ham_enabled", "on")):
        svc.set(key, value, "test")
    master = render(svc)["master.cf"]
    assert postfix.ports_of(master) == {"in": 2025, "out": 587, "spam": 2525, "ham": 2527}
    assert "content_filter=mkmg-learn:spam" in master and "content_filter=mkmg-learn:ham" in master
    assert "learn --kind ${nexthop} " in master


def test_ports_of_a_stock_master():
    assert postfix.ports_of("# x\nsmtp      inet  n - n - - smtpd\n#submission inet n - n - - smtpd\n") == {"in": 25}
    assert postfix.ports_of("") == {}


def test_policy_takes_the_direction_from_postfix_not_from_the_port():
    assert policy.outbound({"policy_context": "out", "server_port": "2600"})
    assert not policy.outbound({"policy_context": "in", "server_port": "26"})  # the inbound port may be 26 now
    assert policy.outbound({"server_port": "26"}) and not policy.outbound({"server_port": "25"})
    assert policy.outbound({"policy_context": "", "server_port": "26"})


def test_both_restriction_lists_name_their_direction(session):
    main = render(SettingsService(session))["main.cf"]
    lines = {ln.split(" = ")[0]: ln for ln in main.splitlines() if " = " in ln}
    assert "policy_context=in }" in lines["mkmg_in_recipient_restrictions"]
    assert "policy_context=out }" in lines["mkmg_out_recipient_restrictions"]


# --- no two purposes on one port
def test_ports_must_differ(session):
    svc = SettingsService(session)
    with pytest.raises(SettingError):
        svc.set("mail.port_in", 26, "test")
    with pytest.raises(SettingError):
        svc.set("learn.ham_port", 2525, "test")
    for internal in (8600, 10040, 3310):
        with pytest.raises(SettingError):
            svc.set("mail.port_out", internal, "test")
    errors = svc.set_many({"mail.port_in": "2600", "mail.port_out": "2600"}, "test")
    assert set(errors) == {"mail.port_in", "mail.port_out"} and svc.get("mail.port_in") == 25
    assert not svc.set_many({"mail.port_in": "26", "mail.port_out": "25"}, "test")  # a swap is fine
    assert (svc.get("mail.port_in"), svc.get("mail.port_out")) == (26, 25)


# --- firewall and SELinux
class Run:
    def __init__(self, fail=()):
        self.calls, self.fail = [], fail

    def __call__(self, argv, **_):
        self.calls.append(" ".join(argv))
        bad = any(f in self.calls[-1] for f in self.fail)
        return subprocess.CompletedProcess(argv, 1 if bad else 0, "", "")


def test_firewall_follows_the_main_ports(tmp_path):
    managed, learnt = tmp_path / "ports", tmp_path / "learn"
    run = Run()
    assert firewall.sync_main_ports([25, 26, 8006], run, managed, learnt) == "" and not run.calls  # not ours
    managed.write_text("25/tcp 26/tcp 8006/tcp\n")
    assert firewall.sync_main_ports([25, 26, 8006], run, managed, learnt) == ""
    note = firewall.sync_main_ports([25, 2600, 8006], run, managed, learnt)
    assert "opened 2600/tcp" in note and "closed 26/tcp" in note
    assert managed.read_text().split() == ["25/tcp", "2600/tcp", "8006/tcp"]
    assert not any("reload" in c for c in run.calls)


def test_port_that_changes_its_purpose_stays_open(tmp_path):
    managed, learnt = tmp_path / "ports", tmp_path / "learn"
    managed.write_text("25/tcp 26/tcp 8006/tcp\n")
    learnt.write_text("2525/tcp\n")
    run = Run()  # 26 becomes a learning port, 2525 the outbound one: the learning ports go first
    firewall.sync_learn_ports([26], run, managed, learnt)
    firewall.sync_main_ports([25, 2525, 8006], run, managed, learnt)
    last = {}
    for c in run.calls:
        if "-port=" in c:
            last[c.split("-port=")[1]] = "add" if "--add" in c else "remove"
    assert last.get("2525/tcp") != "remove" and last.get("26/tcp") != "remove"


def test_selinux_labels_only_our_ports(tmp_path):
    state, run = tmp_path / "se", Run()
    assert "2527/tcp" in selinux_ports.sync([25, 26, 2527], run, state)
    assert state.read_text().split() == ["26", "2527"]
    assert not any(" 25" in c and c.endswith(" 25") for c in run.calls) and not any("-m" in c.split() for c in run.calls)
    assert selinux_ports.sync([25, 26, 2527], run, state) == ""
    assert "2527/tcp released" in selinux_ports.sync([25, 26], run, state)
    off = Run(fail=["selinuxenabled"])
    assert selinux_ports.sync([25, 2600], off, tmp_path / "none") == "" and len(off.calls) == 1


# --- the console port, root side
class Server:
    """systemd and the console: it answers on the port of the bootstrap file as of its last restart."""

    def __init__(self, tmp_path, broken=()):
        self.env = tmp_path / "mkmg.env"
        self.env.write_text("MKMG_WEB_PORT=8600\n", encoding="utf-8")
        self.net = tmp_path / "net"
        self.net.mkdir()
        self.port, self.broken, self.calls, self.lines, self.fw = 8006, set(broken), [], [], []
        self.busy: set[int] = set()

    def run(self, argv, **_):
        self.calls.append(" ".join(argv))
        if argv[1:3] == ["restart", "mkmg-console"]:
            self.port = consoleport.current(self.env)
        return subprocess.CompletedProcess(argv, 0, "", "")

    def make(self, tmp_path):
        return ConsolePort("/opt/mkmg", self.run, lambda *a: self.lines.append(a), self.net,
                           lock=tmp_path / "lock", env_file=self.env, busy=lambda p: p in self.busy,
                           alive=lambda p: p == self.port and p not in self.broken,
                           firewall=lambda ports: self.fw.append(list(ports)) or "")

    @property
    def state(self):
        return consoleport.read_state(self.net)


def test_new_port_waits_and_a_sign_in_keeps_it(tmp_path):
    srv = Server(tmp_path)
    c = srv.make(tmp_path)
    c.apply_port(9443, "admin")
    assert srv.port == 9443 and srv.state["phase"] == "pending" and set(srv.fw[-1]) == {8006, 9443}
    timer = next(i for i, x in enumerate(srv.calls) if "systemd-run" in x)
    restart = next(i for i, x in enumerate(srv.calls) if "restart mkmg-console" in x)
    assert timer < restart  # the way back exists before anything changes
    assert "MKMG_WEB_PORT=8600" in srv.env.read_text()
    with pytest.raises(NetError):
        c.keep_port("0" * 16, "admin")
    c.keep_port(srv.state["id"], "admin")
    assert srv.state["phase"] == "kept" and srv.fw[-1] == [9443]
    assert c.settle_port(srv.state["id"]) == "nothing to return" and srv.port == 9443
    assert [x[1] for x in srv.lines] == ["console.port.set", "console.port.keep"]


def test_unopened_port_returns(tmp_path):
    srv = Server(tmp_path)
    c = srv.make(tmp_path)
    c.apply_port(9443, "admin")
    assert "nothing" in c.settle_port("f" * 16) and srv.port == 9443  # the timer of another change
    c.settle_port(srv.state["id"])
    assert srv.port == 8006 and srv.state["phase"] == "returned" and srv.fw[-1] == [8006]
    assert srv.lines[-1][1] == "console.port.return.timeout"


def test_port_that_does_not_work_returns_at_once(tmp_path):
    srv = Server(tmp_path, broken={9443})
    with pytest.raises(Failed):
        srv.make(tmp_path).apply_port(9443, "admin")
    assert srv.port == 8006 and srv.state["reason"] == "failed" and consoleport.current(srv.env) == 8006


def test_return_that_fails_is_tried_again(tmp_path):
    srv = Server(tmp_path)
    c = srv.make(tmp_path)
    c.apply_port(9443, "admin")
    srv.broken.add(8006)
    with pytest.raises(Failed):
        c.settle_port(srv.state["id"])
    assert srv.state["phase"] == "pending"
    srv.broken.clear()
    c.settle_port(srv.state["id"])
    assert srv.state["phase"] == "returned" and srv.port == 8006


def test_reboot_before_the_confirmation(tmp_path):
    srv = Server(tmp_path)
    c = srv.make(tmp_path)
    assert c.boot_port() is False
    c.apply_port(9443, "admin")
    assert c.boot_port() is True and consoleport.current(srv.env) == 8006
    assert "recorded" in c.audit_boot_port() and srv.lines[-1][1] == "console.port.return.reboot"
    assert srv.fw[-1] == [8006] and "nothing" in c.audit_boot_port() and c.boot_port() is False


@pytest.mark.parametrize("port", [80, 8600, 10040, 8006, 2526, 70000])
def test_bad_console_ports_change_nothing(tmp_path, port):
    srv = Server(tmp_path)
    srv.busy = {2526}
    with pytest.raises(NetError):
        srv.make(tmp_path).apply_port(port, "admin")
    assert srv.calls == [] and srv.state == {}


def test_requests_and_handlers(tmp_path):
    assert rootreq.check("port-apply", {"port": 9443}) == {"port": 9443}
    for bad in ({}, {"port": "9443"}, {"port": True}, {"port": 80}):
        with pytest.raises(rootreq.RequestError):
            rootreq.check("port-apply", bad)
    with pytest.raises(rootreq.RequestError):
        rootreq.check("port-keep", {"id": "../x"})
    srv = Server(tmp_path)
    h = cli_net.handlers(str(tmp_path), make_port=lambda: srv.make(tmp_path))
    assert h["port-apply"]({"port": 9443, "actor": "admin"})[0] == 0
    assert h["port-apply"]({"port": 9444, "actor": "admin"})[0] == 1  # one change at a time
    assert h["port-keep"]({"id": srv.state["id"], "actor": "admin"})[0] == 0


# --- the page
@pytest.fixture
def console(engine, starter, vault, tmp_path):
    add_users(starter)
    (tmp_path / "net").mkdir()
    taken = {2526}
    client, _host = make_client(engine, vault, tmp_path, net_dir=str(tmp_path / "net"), console_port=8006,
                                port_probe=lambda p: p in taken)
    login(client, "claude-admin")
    return client, starter, tmp_path


def requests(tmp_path):
    queues = [rootreq.dirs(str(tmp_path / "data"), net)[0] for net in (False, True)]
    got = [json.loads(p.read_text()) for q in queues for p in q.glob("*.json")]
    return sorted(got, key=lambda x: (x["id"][:14], x["kind"] != "port-apply"))


def test_ports_are_saved_in_the_web(console):
    client, db, tmp = console
    url = "/config/mailproxy?tab=ports"
    page = client.get(url).text
    for key in ("mail.port_in", "mail.port_out", "learn.port", "learn.ham_port"):
        assert f'name="{key}"' in page
    data = {"csrf": csrf(client, url), "mail.port_in": "25", "mail.port_out": "2600", "learn.port": "2525",
            "learn.ham_port": "2527"}
    for bad in ("2526", "8006", "25"):  # another service, the console, our own other port
        r = client.post(url, data={**data, "mail.port_out": bad}, follow_redirects=False)
        db.expire_all()
        assert r.status_code == 400 and SettingsService(db).get("mail.port_out") == 26, bad
    r = client.post(url, data=data, follow_redirects=False)
    db.expire_all()
    assert r.status_code == 303 and SettingsService(db).get("mail.port_out") == 2600
    assert [x["kind"] for x in requests(tmp)] == ["apply"]


def test_console_port_is_asked_for_and_confirmed_on_the_new_address(console):
    client, _db, tmp = console
    token = csrf(client)
    for bad in ("80", "8006", "25", "2526", "10040", "x", "99999"):
        assert client.post("/config/console-port", data={"csrf": token, "port": bad}).status_code == 400, bad
    assert requests(tmp) == []
    r = client.post("/config/console-port", data={"csrf": token, "port": "9443"})
    assert r.status_code == 200 and "https://testserver:9443/config/mailproxy?tab=ports" in r.text
    (tmp / "net" / consoleport.STATE).write_text(json.dumps(
        {"id": "a" * 16, "old": 8006, "new": 9443, "phase": "pending"}), encoding="utf-8")
    assert "moved to port 9443" in client.get("/dashboard").text  # reached by another way: not a confirmation
    assert [x["kind"] for x in requests(tmp)] == ["port-apply"]
    for _ in range(2):
        assert "The port is confirmed" in client.get("https://testserver:9443/dashboard").text
    assert [(x["kind"], x["args"]) for x in requests(tmp)][1:] == [("port-keep", {"id": "a" * 16})]


def test_only_an_administrator_moves_the_console(console):
    client, _db, tmp = console
    login(client, "claude-audit")
    token = csrf(client)
    assert client.post("/config/console-port", data={"csrf": token, "port": "9443"}).status_code == 403
    (tmp / "net" / consoleport.STATE).write_text(json.dumps(
        {"id": "a" * 16, "old": 8006, "new": 9443, "phase": "pending"}), encoding="utf-8")
    client.get("https://testserver:9443/dashboard")
    assert requests(tmp) == []


def test_links_of_the_reports_with_the_old_port_are_named(console):
    client, db, _tmp = console
    svc = SettingsService(db)
    svc.set("quarantine.public_url", "https://gw.example.local:9999", "test")
    assert "https://gw.example.local:9999" in client.get("/config/mailproxy?tab=ports").text
    svc.set("quarantine.public_url", "https://gw.example.local:8006", "test")
    assert "lead to another port" not in client.get("/config/mailproxy?tab=ports").text


def test_senders_and_ports_tabs(console):
    client, db, _tmp = console
    assert "Senders of normal mail" in client.get("/config/spam?tab=senders").text
    page = client.get("/config/spam?tab=learn").text
    assert 'name="learn.ham_enabled"' in page and 'name="learn.ham_port"' in page
    assert "Learning port: normal mail" in client.get("/config/spam?tab=model").text
    assert db.scalars(select(Audit).where(Audit.action.like("console.%"))).all() == []


def test_env_file_is_the_one_the_console_reads():
    assert str(consoleport.ENV_FILE).replace("\\", "/") == config.ENV_FILE


@pytest.mark.parametrize(("url", "ok"), [
    ("https://gw.example.local:8006", True), ("https://gw.example.local:8006/q", True),
    ("https://gw.example.local", True), ("https://gw.example.local:0", False),
    ("https://gw.example.local:70000", False), ("https://gw.example.local:", False),
    ("https://gw.example.local:80:06", False), ("http://gw.example.local:8006", False),
])
def test_link_address_of_the_reports_takes_a_port(session, url, ok):
    svc = SettingsService(session)
    if ok:
        svc.set("quarantine.public_url", url, "test")
        assert svc.get("quarantine.public_url") == url
    else:
        with pytest.raises(SettingError):
            svc.set("quarantine.public_url", url, "test")
