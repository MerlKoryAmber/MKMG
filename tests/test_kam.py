"""KAM rules (ADR-0022): the second scan, shadow and influence, rule updates with a way back, the console."""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import replace
from pathlib import Path

import pytest

from console_support import add_users, csrf, login, make_client
from gw.db.models import Message, Verdict
from gw.mail import checks, kam, sa_rules, services_conf
from gw.mail.dispatch import _verdicts
from gw.mail.scanners import CheckUnavailable, Result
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
    got = kam.ask(RAW, 5, 1000, lambda r, t, m: Result("spam", "scored", 5.5, "A,B,KAM_X,KAM_Y"))(MAIN)
    assert (got.source, got.result, got.score, got.detail) == ("kam", "scored", 2.5, "KAM_X,KAM_Y")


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
    sv.spamassassin_kam = lambda r, t, m: asked.append(1) or Result("spam", "scored", 1.0, "")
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


def test_kam_error_never_matches_and_adds_nothing():
    f = replace(facts(), verdicts={"spam": FV("scored", 3.0), "kam": FV("error")})
    item = objects.prepare("what", "kam_score", {"min": -100}, lambda k: None)
    assert f.spam_score == 3.0 and not objects.match_what(item, f)
    with pytest.raises(objects.ObjectError):
        objects.prepare("what", "kam_score", {"min": "x"}, lambda k: None)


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


# --- updates -----------------------------------------------------------------------------------------------
class FakeSA:
    """sa-update, spamassassin and perl of a host; ``new`` is what the channels offer."""

    def __init__(self):
        self.new = {"stock": "100", "kam": "200"}
        self.lint_ok = True
        self.calls = []

    def __call__(self, cmd, **_kw):
        self.calls.append(cmd)
        rc, out = 0, ""
        if cmd[:2] == ["spamassassin", "--version"]:
            out = "SpamAssassin version 4.0.1\n"
        elif cmd[0] == "spamassassin":
            rc = 0 if self.lint_ok else 1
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
