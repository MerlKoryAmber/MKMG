"""KAM rules (ADR-0022): the second scan, shadow and influence, rule updates with a way back, the console."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

from console_support import add_users, csrf, login, make_client
from gw import backup_root, cli_mail, cli_spamrules
from gw.db.models import Message, Verdict
from gw.mail import checks, kam, sa_rules, services_conf
from gw.mail.dispatch import _verdicts
from gw.mail.scanners import CheckUnavailable, Result
from gw.model import learn
from gw.rules import objects
from gw.rules.facts import Verdict as FV
from gw.settings import SettingsService
from gw.web import pages_kam
from rules_support import env, facts, services
from rules_support import run as run_filter

RAW = b"Subject: claude kam\n\nhi\n"
MAIN = Result("spam", "scored", 3.0, "A,B")


# --- the second scan ---------------------------------------------------------------------------------------
def test_kam_score_is_the_difference_and_only_new_tests_are_named():
    def ask(score, tests, **off):
        got = kam.ask(RAW, 5, 1000, lambda r, t, m: Result("spam", "scored", score, tests),
                      lambda: ({"A": 1.0, "B": -5.0}, {**{"B": -3.0, "C": 2.0}, **off}))(MAIN)
        return got.source, got.result, got.score, got.detail

    assert ask(5.5, "A,B,KAM_X,KAM_Y") == ("kam", "scored", 2.5, "KAM_X,KAM_Y,B*")
    assert ask(2.0, "A,B") == ("kam", "scored", -1.0, "B*")
    # main 3.0 = A 1, B -5, C 7 …: a list that did not answer the second time neither adds nor lowers
    assert ask(8.0, "A") == ("kam", "scored", 0.0, "-B")
    assert ask(10.0, "A,KAM_X") == ("kam", "scored", 2.0, "KAM_X,-B")


def test_a_stock_rule_switched_off_for_kam_changes_the_score():
    got = kam.ask(RAW, 5, 1000, lambda r, t, m: Result("spam", "scored", 8.0, "A"),
                  lambda: ({"A": 1.0, "B": -5.0}, {"B": 0.0}))(MAIN)
    assert (got.score, got.detail) == (5.0, "B*")


def test_a_lost_rule_with_an_unknown_score_lowers_nothing():
    got = kam.ask(RAW, 5, 1000, lambda r, t, m: Result("spam", "scored", 1.0, "A"))(MAIN)
    assert (got.score, got.detail) == (0.0, "-B")


def test_tables_of_the_filter(tmp_path):
    (tmp_path / "index.json").write_text(json.dumps({"rules": INDEX, "stock": {"FH_FROM_CASH": 1.5, "A": 1.0}}))
    main, changed = sa_rules.tables({}, {"A": 3.0}, tmp_path)
    assert main == {"FH_FROM_CASH": 1.5, "A": 3.0} and changed == {"FH_FROM_CASH": 2.0}  # DMARC_PASS: as without KAM
    assert sa_rules.tables({"DMARC_PASS": 1.0}, {"FH_FROM_CASH": 4.0}, tmp_path)[1] == {"DMARC_PASS": 1.0}
    assert sa_rules.tables({}, {}, tmp_path / "none") == ({}, {})


def test_kam_failure_or_silence_is_a_verdict_never_an_exception():
    def broken(*_a):
        raise CheckUnavailable("spamd: refused")

    assert kam.ask(RAW, 5, 1000, broken)(MAIN).result == "error"
    t0 = time.monotonic()
    got = kam.ask(RAW, 0.1, 1000, lambda *_a: time.sleep(3))(MAIN)
    assert got.result == "error" and "no answer" in got.detail and time.monotonic() - t0 < 2
    assert kam.ask(RAW, 5, 1000, lambda *_a: MAIN)(Result("spam", "skipped")).result == "not_checked"


def _cfg(session, **kw):
    s = SettingsService(session)
    for k, v in kw.items():
        s.set(k.replace("__", "."), v, "test")
    return checks.CheckConfig.load(session)


def _with_kam(score=5.0, **kw):
    sv = services(**kw)
    sv.spamassassin_kam = lambda r, t, m: Result("spam", "scored", score, "TEST,KAM_X")
    return sv


def test_kam_is_asked_only_when_it_is_on(session):
    asked = []
    sv = services()
    sv.spamassassin_kam = lambda r, t, m: asked.append(1) or Result("spam", "scored", 1.0, "TEST")
    assert "kam" not in {r.source for r in checks.run_checks(RAW, "out", None, _cfg(session), sv)}
    assert asked == []
    cfg = _cfg(session, kam__mode="shadow")
    out = {r.source: r for r in checks.run_checks(RAW, "out", None, cfg, sv)}
    assert out["kam"].score == 0.5 and out["spam"].score == 0.5
    assert ("X-MKMG-KAM", "0.5") in checks.headers(list(out.values()), None)
    assert "kam" not in {r.source for r in checks.run_checks(RAW, "out", None, replace(cfg, spam_max_bytes=5), sv)}


# --- what the rules see ------------------------------------------------------------------------------------
@pytest.mark.parametrize(("direction", "allowed", "total", "matches"), [
    ("in", False, 3.0, False), ("in", True, 5.5, True), ("out", False, 3.0, False), ("out", True, 3.0, True)])
def test_shadow_changes_nothing_and_outbound_only_by_its_own_object(direction, allowed, total, matches):
    seen = _verdicts([MAIN, Result("kam", "scored", 2.5, "KAM_X")], kam_allowed=allowed)
    f = replace(facts(direction=direction), verdicts=seen)
    item = objects.prepare("what", "kam_score", {"min": 2.5}, lambda k: None)
    assert f.spam_score == total and objects.match_what(item, f) is matches


def test_the_model_learns_without_kam_and_no_spam_check_means_no_kam(session, monkeypatch):
    asked = []
    sv = services()
    sv.spamassassin_kam = lambda r, t, m: asked.append(1) or Result("spam", "scored", 9.0, "")
    cfg = _cfg(session, kam__mode="on")
    checks.run_checks(RAW, "in", None, replace(cfg, spam=False), sv)
    learn.learn(session, RAW, sv)
    assert asked == []


def test_kam_error_never_matches_and_adds_nothing():
    f = replace(facts(), verdicts={"spam": FV("scored", 3.0), "kam": FV("error")})
    item = objects.prepare("what", "kam_score", {"min": -100}, lambda k: None)
    assert f.spam_score == 3.0 and not objects.match_what(item, f)
    with pytest.raises(objects.ObjectError):
        objects.prepare("what", "kam_score", {"min": "x"}, lambda k: None)
    for bad in ("nan", "-inf"):
        with pytest.raises(objects.ObjectError):
            objects.prepare("what", "kam_score", {"min": bad}, lambda k: None)


@pytest.mark.parametrize(("mode", "status"), [("shadow", "delivered"), ("on", "quarantined")])
def test_filter_quarantines_by_kam_only_when_it_is_on(starter, factory, monkeypatch, vault, mode, status):
    SettingsService(starter).set("kam.mode", mode, "test")
    monkeypatch.setattr(kam.scanners, "spamassassin",
                        lambda r, t, m, addr=None: Result("spam", "scored", 7.0, "TEST,KAM_X"))
    rc, _sm = run_filter(factory, monkeypatch, vault, RAW, env())
    with factory() as s:
        msg = s.query(Message).one()
        assert rc == 0 and [r.status for r in msg.recipients] == [status]
        assert s.query(Verdict).filter_by(source="kam").one().score == 6.5


# --- the site file -----------------------------------------------------------------------------------------
INDEX = [{"name": "KAM_X", "score": 5.0, "stock": None, "text": "claude bad thing"},
         {"name": "KAM_DMARC_REJECT", "score": 7.0, "stock": None, "text": "dmarc"},
         {"name": "DMARC_PASS", "score": -0.1, "stock": -0.001, "text": ""},
         {"name": "FH_FROM_CASH", "score": 2.0, "stock": 1.5, "text": "cash"}]


def test_dmarc_rules_are_as_without_kam_unless_the_owner_sets_a_score():
    text = services_conf.render_kam("shadow", "KAM_X=1.5 GONE_RULE=3", INDEX)
    lines = text.splitlines()[1:]
    assert lines == ["score KAM_DMARC_REJECT 0", "score DMARC_PASS -0.001", "score KAM_X 1.5"]
    assert "score KAM_DMARC_REJECT 2" in services_conf.render_kam("on", "KAM_DMARC_REJECT=2", INDEX).splitlines()
    assert services_conf.render_kam("off", "KAM_X=1.5", INDEX) is None
    both = services_conf.render_kam("on", "", INDEX, both="DMARC_PASS=-5")  # mkmg.cf sets it for both instances
    assert "DMARC_PASS" not in both and "score KAM_DMARC_REJECT 0" in both


def test_kam_waits_for_a_part_of_the_filter_limit_only(session):
    cfg = _cfg(session, kam__timeout_seconds=120, filter__time_limit_seconds=60)
    assert cfg.kam_timeout == 20


# --- updates -----------------------------------------------------------------------------------------------
class FakeSA:
    """sa-update, spamassassin and perl of a host; ``new`` is what the channels offer."""

    def __init__(self):
        self.new = {"stock": "100", "kam": "200"}
        self.lint_ok = self.perl_ok = True
        self.calls = []

    def __call__(self, cmd, **_kw):
        self.calls.append(cmd)
        rc, out = 0, ""
        if cmd[:2] == ["spamassassin", "--version"]:
            out = "SpamAssassin version 4.0.1\n"
        elif cmd[0] == "spamassassin":
            rc = 0 if self.lint_ok else 1
        elif cmd[0] == "perl" and not self.perl_ok:
            rc = 2
        elif cmd[0] == "perl":
            out = "A\t1\tstock rule\n" + ("KAM_X\t5\tnew rule\n" if Path(cmd[2]).name == "rules" else "")
        elif "--import" not in cmd:
            ch = next(k for k, v in sa_rules.CHANNELS.items() if v in cmd)
            stage = Path(cmd[cmd.index("--updatedir") + 1])
            if sa_rules.version_of(stage, ch) == self.new[ch]:
                rc = 1
            else:
                put(stage, ch, self.new[ch])
        return type("R", (), {"returncode": rc, "stdout": out, "stderr": ""})()


def put(place, channel, version):
    name = sa_rules.folder(channel)
    (place / name).mkdir(parents=True, exist_ok=True)
    (place / name / "rules.cf").write_text(version)
    (place / f"{name}.cf").write_text(f"# UPDATE version {version}\ninclude {name}/rules.cf\n")


@pytest.fixture()
def store(tmp_path, monkeypatch):
    """The real folders; where links need a privilege (Windows), a copy stands for a link."""
    try:
        os.symlink(tmp_path / "x", tmp_path / "probe-link")
    except OSError:
        monkeypatch.setattr(Path, "symlink_to", lambda self, src: shutil.copytree(src, self)
                            if Path(src).is_dir() else shutil.copy(src, self))
        real = Path.unlink
        monkeypatch.setattr(Path, "unlink", lambda self, **kw: shutil.rmtree(self)
                            if self.is_dir() else real(self, **kw))
    site = tmp_path / "site"
    site.mkdir()
    (site / "init.pre").write_text("")
    (site / "mkmg.cf").write_text("")
    s = sa_rules.Store(base=tmp_path / "kam-base", site=site, run=FakeSA())
    put(s.live(), "stock", "100")
    return s


def versions(store, ch):
    cur, prev = store.current(ch), store.previous(ch)
    name = sa_rules.folder(ch)
    got = sa_rules.version_of(cur, ch)
    assert got is None or (cur / name / "rules.cf").read_text() == got  # the folder and its .cf together
    return got, sa_rules.version_of(prev, ch)


def test_first_update_next_update_and_nothing_new(store):
    ran = []
    assert "none -> 200" in store.update("kam", lambda: ran.append(1))
    assert versions(store, "kam") == ("200", None) and ran == [1]
    assert (store.kam_rules / "updates_spamassassin_org.cf").exists()
    assert [r["name"] for r in sa_rules.read_index(store.root)] == ["KAM_X"]
    assert "newest" in store.update("kam", lambda: ran.append(2)) and ran == [1]
    store.run.new["kam"] = "201"
    store.update("kam", lambda: ran.append(3))
    assert versions(store, "kam") == ("201", "200")
    assert store.state()["kam"]["previous"] == "200" and not (store.root / "kam" / "stage").exists()


@pytest.mark.parametrize("channel", ["stock", "kam"])
def test_an_update_that_does_not_work_is_put_back(store, channel):
    if channel == "kam":
        store.update("kam", lambda: None)
    before = versions(store, channel)
    store.run.new[channel] = "300"
    seen = []

    def activate():
        seen.append(versions(store, channel)[0])
        if seen[-1] == "300":
            raise sa_rules.RulesError("no answer")

    with pytest.raises(sa_rules.RulesError, match="is back"):
        store.update(channel, activate)
    assert seen == ["300", before[0]] and versions(store, channel) == before
    st = store.state()[channel]
    assert "no answer" in st["error"] and st["held"] == "300"
    assert "held back" in store.update(channel, activate)  # the timer does not try it every night
    with pytest.raises(sa_rules.RulesError):
        store.update(channel, activate, by_hand=True)  # the button does


@pytest.mark.parametrize("exc", [RuntimeError("database"), ValueError("json"), subprocess.TimeoutExpired("x", 1)])
@pytest.mark.parametrize("channel", ["stock", "kam"])
def test_any_failure_puts_the_old_version_back(store, channel, exc):
    store.update("kam", lambda: None)
    before = versions(store, channel)
    store.run.new[channel] = "300"

    def activate():
        if versions(store, channel)[0] == "300":
            raise exc

    with pytest.raises(sa_rules.RulesError, match="is back"):
        store.update(channel, activate)
    st = store.state()[channel]
    assert versions(store, channel) == before and st["held"] == "300" and st["pending"] is None and st["error"]


class Killed(BaseException):
    """The process is gone: nothing after it runs, not even the handlers of Exception."""


@pytest.mark.parametrize("first", [False, True])
@pytest.mark.parametrize("step", range(1, 13))
def test_a_killed_update_is_undone_or_finished(store, monkeypatch, step, first):
    channel = "kam"
    if not first:
        store.update("kam", lambda: None)
        store.run.new["kam"] = "201"
        store.update("kam", lambda: None)
    old = versions(store, "kam")
    store.run.new["kam"] = "300"
    count, real = [0], os.rename

    def tick():
        count[0] += 1
        if count[0] == step:
            raise Killed

    def rename(a, b):
        tick()
        real(a, b)
        tick()

    monkeypatch.setattr(sa_rules.os, "rename", rename)
    done = False
    try:
        store.update(channel, tick)
        done = True
    except Killed:
        pass
    monkeypatch.setattr(sa_rules.os, "rename", real)
    committed = done or store.state()["kam"].get("pending") is None
    text = store.recover("kam")
    if committed:
        assert versions(store, "kam") == ("300", old[0]) and text is None
    else:
        assert versions(store, "kam") == old and "interrupted" in text
    assert store.recover("kam") is None and not store.keep("kam").exists() and not store.unfinished()
    store.run.new["kam"] = "301"
    store.update("kam", lambda: None)  # and the next update works
    assert versions(store, "kam")[0] == "301"


@pytest.mark.parametrize("state", ["", "[]", "{\"stock\": null}", "{\"stock\": {\"pending\": true}}"])
@pytest.mark.parametrize("step", [1, 2, 3, 4])
def test_a_lost_state_file_does_not_lose_the_rules(store, monkeypatch, step, state):
    store.run.new["stock"] = "300"
    count, real = [0], os.rename

    def rename(a, b):
        real(a, b)
        count[0] += 1
        if count[0] == step:
            raise Killed

    monkeypatch.setattr(sa_rules.os, "rename", rename)
    with pytest.raises(Killed):
        store.update("stock", lambda: None)
    monkeypatch.setattr(sa_rules.os, "rename", real)
    (store.root / "state.json").write_text(state)
    assert "is back" in store.recover("stock") and versions(store, "stock") == ("100", None)


def test_an_interrupted_change_that_cannot_be_undone_blocks_the_next_one(store):
    store.note("stock", pending={"version": "300", "before": "100"})
    for go in (lambda: store.update("stock", lambda: None, by_hand=True), lambda: store.go_back("stock", lambda: None)):
        store.run.new["stock"] = "301"
        put(store.previous("stock"), "stock", "99")
        with pytest.raises(sa_rules.RulesError, match="not undone"):
            go()
    assert versions(store, "stock")[0] == "100"


def test_a_failed_way_back_is_shown_and_blames_nobody(store):
    store.run.new["stock"] = "300"
    store.update("stock", lambda: None)

    def activate():
        if versions(store, "stock")[0] == "100":
            raise RuntimeError("claude trouble")

    with pytest.raises(sa_rules.RulesError):
        store.go_back("stock", activate)
    st = store.state()["stock"]
    assert versions(store, "stock") == ("300", "100") and "claude trouble" in st["error"] and st["held"] is None


def test_kam_trouble_does_not_stop_the_stock_rules(store):
    store.update("kam", lambda: None)
    store.run.perl_ok = False
    store.run.new["stock"] = "300"
    store.update("stock", lambda: None)
    assert versions(store, "stock") == ("300", "100") and "cannot list" in store.state()["kam"]["error"]


# --- mkmg spamrules / checks apply: services of the host ---------------------------------------------------
@pytest.fixture()
def host(store, monkeypatch):
    """The commands of cli_spamrules on the fake folders; ``log`` has every systemctl call and probe."""
    h = type("Host", (), {})()
    h.log, h.mode, h.bad, h.on, h.store = [], "shadow", set(), {"spamassassin"}, store
    h.render_ok = True

    def systemctl(*a):
        h.log.append(" ".join(a))
        if a[0] == "is-active":
            return 0 if a[-1] in h.on else 3
        if a[0] == "restart":
            h.on.add(a[1])
        if a[0] == "disable":
            h.on.discard(a[-1])
        return 0

    def probe(addr, name):
        h.log.append(f"probe {name}")
        if name in h.bad:
            raise sa_rules.RulesError(f"{name} does not answer")

    def files(_cfg=None):
        if not h.render_ok:
            raise RuntimeError("database is down")
        return {str(services_conf.KAM_CF): None if h.mode == "off" else "x"}

    def apply(got):
        cf = store.kam_site / "zz-kam.cf"
        store.kam_site.mkdir(exist_ok=True)
        if got[str(services_conf.KAM_CF)] is None:
            cf.unlink(missing_ok=True)
        else:
            cf.write_text(got[str(services_conf.KAM_CF)])
        return True, "ok"

    h.apply = lambda: cli_spamrules.apply_checks(None)[1]
    h.restarts = lambda unit: h.log.count(f"restart {unit}")
    monkeypatch.setattr(cli_spamrules, "_systemctl", systemctl)
    monkeypatch.setattr(cli_spamrules, "_probe", probe)
    monkeypatch.setattr(cli_spamrules, "_ping", probe)
    monkeypatch.setattr(cli_spamrules, "lock", contextlib.nullcontext)
    monkeypatch.setattr(cli_spamrules, "_need_root", lambda: True)
    monkeypatch.setattr(cli_mail, "_render_checks", files)
    monkeypatch.setattr(services_conf, "apply", apply)
    monkeypatch.setattr(sa_rules, "Store", lambda: store)
    monkeypatch.setattr(backup_root.Service, "setting",
                        lambda _s, k: {"kam.mode": h.mode, "spamrules.auto_update": h.auto}[k])
    h.auto = "on"
    h.update = lambda auto=False: cli_spamrules.cmd_update(None, argparse.Namespace(auto=auto))
    return h


def test_services_are_restarted_only_after_a_change_of_their_files(host):
    kam_unit = cli_spamrules.UNIT
    assert "none -> 200" in host.apply()
    assert (host.restarts("spamassassin"), host.restarts(kam_unit)) == (1, 1)
    assert host.apply().endswith("KAM running")  # nothing changed: no gap in the check
    assert (host.restarts("spamassassin"), host.restarts(kam_unit)) == (1, 1)
    (host.store.site / "mkmg.cf").write_text("score A 2\n")
    host.apply()
    assert (host.restarts("spamassassin"), host.restarts(kam_unit)) == (2, 2)
    host.mode = "off"
    assert host.apply().endswith("KAM off") and f"disable --now {kam_unit}" in host.log


@pytest.mark.parametrize("unit", ["spamassassin", cli_spamrules.UNIT])
def test_a_restart_that_was_missed_or_a_hanging_service_is_repaired_by_the_next_apply(host, unit):
    host.apply()
    (host.store.site / "mkmg.cf").write_text("score A 2\n")
    host.bad = {unit}
    ok, text = cli_spamrules.apply_checks(None)
    assert ok is (unit != "spamassassin") and "does not answer" in text  # KAM never fails the apply
    host.bad = set()
    n = host.restarts(unit)
    assert cli_spamrules.apply_checks(None)[0] and host.restarts(unit) == n + 1  # not "no changes"
    host.bad = {unit}  # the files are the same, but it hangs
    cli_spamrules.apply_checks(None)
    assert host.restarts(unit) == n + 2


def test_rules_go_back_with_the_database_down(host):
    host.apply()
    host.store.run.new["stock"] = "300"
    host.render_ok = False
    n = host.restarts("spamassassin")
    assert host.update() == 1 and versions(host.store, "stock") == ("100", None)
    assert host.restarts("spamassassin") == n + 2 and host.store.state()["stock"]["running"]  # and answered


def test_recover_command_puts_files_and_services_back(host, monkeypatch):
    host.apply()
    assert cli_spamrules.cmd_recover(None, argparse.Namespace(files_only=False)) == 0
    host.store.run.new["stock"] = "300"
    with monkeypatch.context() as m, pytest.raises(Killed):
        m.setattr(host.store, "_refresh", lambda ch: (_ for _ in ()).throw(Killed()))
        host.update()
    assert versions(host.store, "stock")[0] == "300" and host.store.unfinished()
    log = len(host.log)
    assert cli_spamrules.cmd_recover(None, argparse.Namespace(files_only=True)) == 0
    assert versions(host.store, "stock")[0] == "100" and len(host.log) == log  # boot: services come later


def test_apply_on_a_new_host_installs_the_stock_rules_first(host):
    shutil.rmtree(host.store.live())
    assert "none -> 200" in host.apply() and versions(host.store, "stock")[0] == "100"


def test_kam_that_does_not_answer_is_reported_and_never_fails_the_apply(host):
    host.bad = {cli_spamrules.UNIT}
    assert "KAM NOT running" in host.apply() and "does not answer" in host.store.state()["kam"]["error"]
    assert cli_spamrules.UNIT not in host.on  # its set was removed: the service does not go on with it


def test_stock_update_restarts_probes_and_survives_a_broken_kam(host):
    host.apply()
    host.log.clear()
    host.store.run.new["stock"] = "300"
    host.bad = {cli_spamrules.UNIT}
    assert host.update() == 1 and versions(host.store, "stock") == ("300", "100")
    assert "probe spamassassin" in host.log[host.log.index("restart spamassassin"):]
    assert "does not answer" in host.store.state()["kam"]["error"]
    host.bad = set()
    assert host.update() == 0 and host.store.state()["kam"]["error"] is None  # the next run repairs it


def test_stock_rules_that_do_not_answer_go_back_and_the_service_is_started_again(host):
    host.mode = "off"
    host.store.run.new["stock"] = "300"
    host.bad = {"spamassassin"}
    assert host.update() == 1 and versions(host.store, "stock") == ("100", None)
    # new rules, the old ones back, and one more try before giving up until the next run
    assert host.log.count("restart spamassassin") == host.log.count("reset-failed spamassassin") == 3


def test_update_without_network_still_starts_the_service(host, monkeypatch):
    host.apply()
    host.on.clear()
    monkeypatch.setattr(host.store, "_download", lambda *a: (_ for _ in ()).throw(sa_rules.RulesError("no network")))
    assert host.update(auto=True) == 1 and host.on == {"spamassassin", cli_spamrules.UNIT}
    assert "no network" in host.store.state()["stock"]["error"]


def test_first_kam_set_that_does_not_work_leaves_no_service_behind(host):
    host.bad = {cli_spamrules.UNIT}
    assert host.update() == 1 and cli_spamrules.UNIT not in host.on


def test_the_rule_list_follows_the_files(host):
    host.apply()
    path = host.store.root / "index.json"
    path.write_text(json.dumps({"rules": []}))  # written by the gateway before this one, or left by a killed update
    host.apply()
    assert json.loads(path.read_text())["of"] == ["100", "200"]


def test_ping():
    srv = socket.create_server(("127.0.0.1", 0))
    addr = srv.getsockname()

    def serve(answer):
        c, _a = srv.accept()
        c.recv(100)
        c.sendall(answer)
        c.close()

    for answer, good in ((b"SPAMD/1.5 0 PONG\r\n", True), (b"HTTP/1.1 400\r\n", False)):
        t = threading.Thread(target=serve, args=(answer,))
        t.start()
        with contextlib.nullcontext() if good else pytest.raises(sa_rules.RulesError):
            cli_spamrules._ping(addr, "x")
        t.join()
    srv.close()
    with pytest.raises(sa_rules.RulesError):
        cli_spamrules._ping(addr, "x")


def test_the_timer_obeys_the_setting_and_the_held_version(host):
    host.mode, host.auto = "off", "off"
    host.store.run.new["stock"] = "300"
    assert host.update(auto=True) == 0 and versions(host.store, "stock")[0] == "100"
    host.store.note("stock", held="300")
    host.auto = "on"
    host.update(auto=True)
    assert versions(host.store, "stock")[0] == "100"
    host.update()
    assert versions(host.store, "stock")[0] == "300"


def test_rules_that_fail_the_lint_are_never_used(store):
    store.run.lint_ok = False
    store.run.new["stock"] = "300"
    with pytest.raises(sa_rules.RulesError, match="lint"):
        store.update("stock", lambda: pytest.fail("activated"))
    assert versions(store, "stock") == ("100", None)


def test_go_back_and_forth(store):
    store.run.new["stock"] = "300"
    store.update("stock", lambda: None)
    store.go_back("stock", lambda: None)
    assert versions(store, "stock") == ("100", "300") and store.state()["stock"]["held"] == "300"
    assert "held back" in store.update("stock", lambda: None)
    store.go_back("stock", lambda: None)
    assert versions(store, "stock") == ("300", "100") and store.state()["stock"]["held"] is None
    with pytest.raises(sa_rules.RulesError, match="no previous"):
        store.go_back("kam", lambda: None)


def test_the_channel_key_is_pinned(store):
    store.update("kam", lambda: None)
    call = next(c for c in store.run.calls if c[0] == "sa-update" and "--gpgkey" in c)
    assert call[call.index("--gpgkey") + 1] == sa_rules.KAM_FINGERPRINT and "--nogpg" not in call
    assert b"BEGIN PGP PUBLIC KEY BLOCK" in sa_rules.KAM_KEY.read_bytes()


def test_a_kam_service_that_is_switched_off_is_not_shown_as_a_fault(tmp_path, monkeypatch):
    from gw.web import system

    def run(argv, **_kw):
        return type("R", (), {"stdout": "\n".join("inactive" for _ in argv[2:])})()

    monkeypatch.setattr(system, "KAM_CF", tmp_path / "zz-kam.cf")
    assert dict(system.service_states(run))["mkmg-spamd-kam"] == "off"
    assert dict(system.service_states(run))["postfix"] == "inactive"
    (tmp_path / "zz-kam.cf").write_text("")
    assert dict(system.service_states(run))["mkmg-spamd-kam"] == "inactive"


# --- the console -------------------------------------------------------------------------------------------
@pytest.fixture()
def console(engine, starter, vault, tmp_path, monkeypatch):
    monkeypatch.setattr(sa_rules, "read_index", lambda *a: [dict(r) for r in INDEX])
    monkeypatch.setattr(sa_rules, "read_state", lambda *a: {
        "kam": {"version": "200", "previous": "199", "installed_at": "2026-12-22T09:00:00+00:00", "error": None}})
    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    kinds = lambda: sorted(json.loads(x.read_text())["kind"]  # noqa: E731
                           for x in (tmp_path / "data" / "requests").glob("*.json"))
    return client, starter, kinds


def test_scores_page_lists_searches_and_saves(console):
    client, session, kinds = console
    url = "/config/spam?tab=kamscores"
    page = client.get(url).text
    assert all(r["name"] in page for r in INDEX) and "claude bad thing" in page
    assert "FH_FROM_CASH" not in client.get(url + "&q=claude").text
    assert "KAM_X" not in client.get(url + "&show=changed").text
    SettingsService(session).set("spam.custom_scores", "KAM_X=9", "test")
    assert "Custom Scores tab is used" in client.get(url).text
    SettingsService(session).set("spam.custom_scores", "", "test")
    token = csrf(client, url)

    def post(**data):
        return client.post("/config/kam/score", data={"csrf": token, **data}, follow_redirects=False)

    assert "ok=saved" in post(rule="KAM_X", score="1,5", q="claude").headers["location"] and kinds() == []
    session.expire_all()
    s = SettingsService(session)
    assert s.get("kam.scores") == "KAM_X=1.5" and s.get("spam.custom_scores") == ""
    bad = post(rule="KAM_X", score="1000")
    assert bad.status_code == 400 and "-100" in bad.text
    post(rule="NOT_A_RULE", score="1")
    s.set("kam.mode", "shadow", "test")
    assert "ok=requested" in post(rule="KAM_DMARC_REJECT", score="0.5").headers["location"] and kinds() == ["apply"]
    post(rule="KAM_X", score="7", op="reset")
    session.expire_all()
    assert s.get("kam.scores") == "KAM_DMARC_REJECT=0.5"


def test_update_and_rollback_are_root_requests_of_an_administrator(console, engine, vault, tmp_path):
    client, _session, kinds = console
    token = csrf(client, "/config/spam?tab=kam")
    client.post("/config/kam/update", data={"csrf": token})
    client.post("/config/kam/rollback/kam", data={"csrf": token})
    client.post("/config/kam/rollback/other", data={"csrf": token})
    assert kinds() == ["spamrules-rollback", "spamrules-update"]
    auditor, _ = make_client(engine, vault, tmp_path)
    login(auditor, "claude-audit")
    page = auditor.get("/config/spam?tab=kamscores")
    assert page.status_code == 200 and "/config/kam/score" not in page.text
    token = csrf(auditor)
    for path in ("update", "rollback/kam", "score"):
        assert auditor.post(f"/config/kam/{path}", data={"csrf": token}).status_code == 403


def test_what_kam_changes_counts_inbound_messages_at_the_threshold(session):
    def msg(n, direction, spam, k, result="scored"):
        session.add(Message(gw_id=f"gw-{n}", port=25, direction=direction))
        session.flush()
        session.add_all([Verdict(gw_id=f"gw-{n}", source="spam", result="scored", score=spam),
                         Verdict(gw_id=f"gw-{n}", source="kam", result=result, score=k)])

    for n, a in enumerate([("in", 3, 2.5), ("in", 6, 1), ("in", 6, -2), ("in", 1, 1), ("out", 3, 9),
                           ("in", 1, None, "error")]):
        msg(n, *a)
    session.commit()
    c = pages_kam.compare(session, 7)
    assert (c["total"], c["over"], c["added"], c["removed"], c["errors"]) == (4, 2, 1, 1, 1)
    assert {r["gw_id"] for r in c["recent"]} == {"gw-0", "gw-2"}
