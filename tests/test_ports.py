"""ADR-0032: every port of the gateway is set in the web; a wrong console port returns by itself."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from console_support import add_users, csrf, login, make_client
from firewall_support import Firewalld
from gw import cli_mail, cli_net, config, consoleport, rootreq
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
    run = Firewalld("25/tcp", "26/tcp", "8006/tcp")
    assert firewall.sync_main_ports([25, 26, 8006], run, managed, learnt) == "" and not run.calls  # not ours
    managed.write_text("25/tcp 26/tcp 8006/tcp\n")
    assert firewall.sync_main_ports([25, 26, 8006], run, managed, learnt) == ""
    note = firewall.sync_main_ports([25, 2600, 8006], run, managed, learnt)
    assert "opened 2600/tcp" in note and "closed 26/tcp" in note
    assert managed.read_text().split() == ["25/tcp", "2600/tcp", "8006/tcp"]
    assert run.now == run.kept == {"25/tcp", "2600/tcp", "8006/tcp"}
    assert not any("reload" in " ".join(c) for c in run.calls)


def test_port_that_changes_its_purpose_stays_open(tmp_path):
    managed, learnt = tmp_path / "ports", tmp_path / "learn"
    managed.write_text("25/tcp 26/tcp 8006/tcp\n")
    learnt.write_text("2525/tcp\n")
    run = Firewalld("25/tcp", "26/tcp", "8006/tcp", "2525/tcp")  # 26 and 2525 change places
    firewall.sync_learn_ports([26], run, managed, learnt)
    firewall.sync_main_ports([25, 2525, 8006], run, managed, learnt)
    assert run.now == run.kept == {"25/tcp", "26/tcp", "8006/tcp", "2525/tcp"}
    firewall.sync_learn_ports([], run, managed, learnt)
    firewall.sync_main_ports([25, 2525, 8006], run, managed, learnt)
    assert run.now == {"25/tcp", "8006/tcp", "2525/tcp"}


def test_port_opened_by_somebody_else_is_never_closed(tmp_path):
    managed, learnt = tmp_path / "ports", tmp_path / "learn"
    managed.write_text("25/tcp 26/tcp 8006/tcp\n")
    run = Firewalld("25/tcp", "26/tcp", "8006/tcp", "8443/tcp")
    firewall.sync_main_ports([25, 8443, 8006], run, managed, learnt)
    assert managed.read_text().split() == ["25/tcp", "8006/tcp"]
    firewall.sync_main_ports([25, 26, 8006], run, managed, learnt)
    assert run.now == run.kept == {"25/tcp", "26/tcp", "8006/tcp", "8443/tcp"}
    run.kept.discard("8443/tcp")  # somebody's port of this session only
    assert "until a restart" in firewall.sync_main_ports([25, 8443, 8006], run, managed, learnt)
    firewall.sync_main_ports([25, 26, 8006], run, managed, learnt)
    assert "8443/tcp" in run.now and "8443/tcp" not in run.kept


def test_port_that_could_not_be_opened_is_not_left_half_open(tmp_path):
    managed = tmp_path / "ports"
    managed.write_text("25/tcp\n")
    run = Firewalld("25/tcp", fail=["--permanent --add-port=2600/tcp"])
    assert firewall.sync_main_ports([25, 2600], run, managed, tmp_path / "learn").startswith("ERROR")
    assert run.now == {"25/tcp"} and managed.read_text().split() == ["25/tcp"]


def test_selinux_labels_only_our_ports(tmp_path):
    state, run = tmp_path / "se", Run()
    assert "2527/tcp" in selinux_ports.sync([25, 26, 2527], run, state)
    assert state.read_text().split() == ["26", "2527"]
    assert not any("port -a" in c and c.endswith(" 25") for c in run.calls) and not any("-m" in c.split() for c in run.calls)
    assert selinux_ports.sync([25, 26, 2527], run, state) == ""
    assert "2527/tcp released" in selinux_ports.sync([25, 26], run, state)
    assert "-m" not in " ".join(run.calls).split()
    off = Run(fail=["selinuxenabled"])
    assert selinux_ports.sync([25, 2600], off, tmp_path / "none") == "" and len(off.calls) == 1


PORTS_L = """smtp_port_t                    tcp      25, 465, 587, 2700
http_cache_port_t              tcp      8080, 8118, 10001-10010
http_cache_port_t              udp      3130
unreserved_port_t              tcp      61000-65535, 1024-32767
"""


@pytest.mark.parametrize(("mode", "fail", "error"), [("Enforcing", True, True), ("Permissive", True, False),
                                                     ("Enforcing", False, False)])
def test_selinux_failure_stops_only_where_it_matters(tmp_path, mode, fail, error):
    def run(argv, **_):
        out = mode if argv[0].endswith("getenforce") else PORTS_L if "-l" in argv else ""
        return subprocess.CompletedProcess(argv, 1 if fail and "-a" in argv else 0, out, "")

    assert selinux_ports.sync([25, 2600], run, tmp_path / "se").startswith("ERROR") is error


def test_selinux_label_of_somebody_else_is_never_touched(tmp_path):
    calls = []

    def run(argv, **_):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, PORTS_L if "-l" in argv else "Enforcing", "")

    state = tmp_path / "se"
    note = selinux_ports.sync([25, 8080], run, state)
    assert note.startswith("ERROR") and "http_cache_port_t" in note
    assert selinux_ports.sync([25, 2700], run, state) == ""  # a mail port already, by the administrator
    assert not state.exists() and not any("-a" in c or "-d" in c for c in calls)
    assert "10005/tcp is a mail port" in selinux_ports.sync([25, 10005], run, state)  # a range is a default


def test_selinux_port_with_a_foreign_label_can_be_left(tmp_path):
    def run(argv, **_):
        return subprocess.CompletedProcess(argv, 0, PORTS_L if "-l" in argv else "Enforcing", "")

    state = tmp_path / "se"
    state.write_text("26\n")
    assert not selinux_ports.sync([25, 2600], run, state, keep=[25, 8080, 26]).startswith("ERROR")
    assert state.read_text().split() == ["26", "2600"]  # 26 is still in use, 8080 was never ours


# --- one apply: Postfix, SELinux and firewall together
@pytest.fixture
def applied(session, tmp_path, monkeypatch):
    """apply_ports with everything outside the process replaced; ``log`` keeps the order."""
    env = SimpleNamespace(log=[], busy=set(), deaf=False, console=[8006], etc=tmp_path / "etc", selinux="")
    env.etc.mkdir()
    svc = SettingsService(session)

    def apply(files, etc, _backup):
        env.log.append("postfix")
        for name, text in files.items():
            (etc / name).write_text(text, encoding="utf-8")
        if not env.deaf:
            env.busy |= set(postfix.ports_of(files["master.cf"]).values())
        return True, "applied"

    monkeypatch.setattr(postfix, "apply", apply)
    monkeypatch.setattr(firewall, "port_busy", lambda p: p in env.busy)
    monkeypatch.setattr(firewall, "sync_main_ports", lambda p: env.log.append(("main", list(p))) or "")
    monkeypatch.setattr(firewall, "sync_learn_ports", lambda p: env.log.append(("learn", list(p))) or "")
    monkeypatch.setattr(selinux_ports, "sync", lambda p, keep=(): env.log.append(("se", sorted(p), sorted(keep))) or env.selinux)
    monkeypatch.setattr(consoleport, "open_ports", lambda: env.console)
    # as in life: the master that cannot get a port has ended by the time somebody asks
    monkeypatch.setattr(cli_mail, "_postfix_active", lambda: "postfix" not in env.log or not env.deaf)
    monkeypatch.setattr(cli_mail.subprocess, "run",
                        lambda argv, **_: env.log.append(" ".join(argv)) or subprocess.CompletedProcess(argv, 0))

    def go(**settings):
        for k, v in settings.items():
            svc.set(k.replace("__", "."), v, "test")
        env.log.clear()
        return cli_mail.apply_ports(render(svc), env.etc, tmp_path / "b", wait=0)

    env.go = go
    assert go() == 0
    return env


def test_apply_moves_everything_together(applied):
    assert applied.go(mail__port_out=2600, learn__ham_enabled="on") == 0
    assert applied.log == [("se", [25, 2527, 2600], [25, 26]), "postfix", ("learn", [0, 2527]),
                           ("main", [25, 2600, 8006]), ("se", [25, 2527, 2600], [])]


@pytest.mark.parametrize("why", ["busy", "console", "selinux"])
def test_apply_with_a_port_we_cannot_have_changes_nothing(applied, why):
    if why == "busy":
        applied.busy.add(2600)
    elif why == "console":
        applied.console = [9443, 2600]  # the previous port of a console that waits for a sign-in
    else:
        applied.selinux = "ERROR SELinux: port 2600 belongs to x"
    was = (applied.etc / "master.cf").read_text(encoding="utf-8")
    assert applied.go(mail__port_out=2600) == 1
    assert "postfix" not in applied.log and (applied.etc / "master.cf").read_text(encoding="utf-8") == was


def test_apply_goes_back_when_postfix_does_not_listen(applied):
    applied.deaf = True
    was = (applied.etc / "master.cf").read_text(encoding="utf-8")
    assert applied.go(mail__port_out=2600) == 1
    assert (applied.etc / "master.cf").read_text(encoding="utf-8") == was
    assert "systemctl restart postfix" in applied.log and not any(x[0] == "main" for x in applied.log)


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


def test_return_does_not_restart_the_console_for_ever(tmp_path):
    srv = Server(tmp_path)
    c = srv.make(tmp_path)
    c.apply_port(9443, "admin")
    srv.broken.add(8006)
    st = {**srv.state, "deadline": (datetime.now(UTC) - consoleport.GIVE_UP * 2).isoformat()}
    (srv.net / consoleport.STATE).write_text(json.dumps(st), encoding="utf-8")
    c.settle_port(st["id"])
    assert srv.state["phase"] == "returned" and consoleport.current(srv.env) == 8006


def test_previous_port_taken_meanwhile_keeps_the_new_one(tmp_path):
    srv = Server(tmp_path)
    c = srv.make(tmp_path)
    c.apply_port(9443, "admin")
    srv.busy.add(8006)
    assert "stays on port 9443" in c.settle_port(srv.state["id"])
    assert srv.port == 9443 and srv.state["phase"] == "kept" and srv.fw[-1] == [9443]


@pytest.mark.parametrize("port", [8006, 9443, 9555])
def test_the_server_itself_ends_a_waiting_change(tmp_path, port):
    srv = Server(tmp_path)
    c = srv.make(tmp_path)
    c.apply_port(9443, "admin")
    c.set_here(port)
    assert srv.port == port and srv.state["phase"] == "kept" and srv.fw[-1] == [port]


def test_a_bad_port_at_the_server_does_not_confirm_the_waiting_one(tmp_path):
    srv = Server(tmp_path)
    c = srv.make(tmp_path)
    c.apply_port(9443, "admin")
    srv.busy.add(9555)
    with pytest.raises(NetError):
        c.set_here(9555)
    assert srv.state["phase"] == "pending"


def test_console_is_asked_where_it_listens(tmp_path):
    env = tmp_path / "e"
    for line, want in (("", "127.0.0.1"), ("MKMG_CONSOLE_HOST=0.0.0.0", "127.0.0.1"),
                       ("MKMG_CONSOLE_HOST=10.0.0.5", "10.0.0.5")):
        env.write_text(line + "\n", encoding="utf-8")
        assert consoleport._host(env) == want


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


def test_a_refused_port_can_be_changed_back(engine, starter, vault, tmp_path):
    """Root refused 2600: the setting has it, Postfix still has 26, and 26 answers the probe."""
    add_users(starter)
    master = tmp_path / "master.cf"
    master.write_text(render(SettingsService(starter))["master.cf"], encoding="utf-8")
    client, _host = make_client(engine, vault, tmp_path, net_dir=str(tmp_path), console_port=8006,
                                master_cf=str(master), port_probe=lambda p: p in (25, 26))
    login(client, "claude-admin")
    url = "/config/mailproxy?tab=ports"
    token = csrf(client, url)
    for port in ("2600", "26"):
        r = client.post(url, data={"csrf": token, "mail.port_out": port}, follow_redirects=False)
        assert r.status_code == 303, port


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
        assert "it is being confirmed" in client.get("https://testserver:9443/dashboard").text
    assert [(x["kind"], x["args"]) for x in requests(tmp)][1:] == [("port-keep", {"id": "a" * 16})]
    (tmp / "net" / consoleport.STATE).write_text(json.dumps(
        {"id": "a" * 16, "old": 8006, "new": 9443, "phase": "kept"}), encoding="utf-8")
    said = ["port of the console is confirmed" in client.get("https://testserver:9443/dashboard").text for _ in "12"]
    assert said == [True, False]
    client.app.state.web.extra["port_kept"] = "a" * 16
    r = client.post("/config/console-port", data={"csrf": csrf(client, "/audit"), "port": "9555"})
    assert r.status_code == 200 and "port of the console is confirmed" not in r.text


def test_learning_port_taken_by_another_service_cannot_be_turned_on(engine, starter, vault, tmp_path):
    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path, net_dir=str(tmp_path), console_port=8006,
                                port_probe=lambda p: p in (2527, 25))
    login(client, "claude-admin")
    url = "/config/spam?tab=learn"
    token = csrf(client, url)
    r = client.post(url, data={"csrf": token, "learn.ham_enabled": "on"}, follow_redirects=False)
    assert r.status_code == 400 and "already used by another service" in r.text and requests(tmp_path) == []
    r = client.post(url, data={"csrf": token, "learn.enabled": "on"}, follow_redirects=False)
    assert r.status_code == 303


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


def test_console_stops_with_open_browser_connections(tmp_path, monkeypatch):
    """A connection without a request must not hold a restart: the server the console starts ends in time."""
    import socket
    import threading
    import time

    import uvicorn

    from gw import cli_console

    got = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: got.update(kw))
    monkeypatch.setattr("gw.db.make_engine", lambda _url: None)
    monkeypatch.setattr("gw.web.app.create_app", lambda *_a, **_k: None)
    cli_console.cmd_console(config.load({"MKMG_DATA_DIR": str(tmp_path)}), None)
    limit = got["timeout_graceful_shutdown"]
    assert 0 < limit <= 5

    async def app(scope, receive, send):
        pass

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, port=port, lifespan="off", log_level="critical",
                                           timeout_graceful_shutdown=limit))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    with socket.create_connection(("127.0.0.1", port)):
        time.sleep(0.2)
        server.should_exit = True
        thread.join(limit + 5)
        assert not thread.is_alive()
