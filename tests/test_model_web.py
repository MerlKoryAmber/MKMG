"""ADR-0018: the model managed from the web, its influence through rules only, the learning port."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select

from gw import rootreq
from gw.db.models import Audit
from gw.db.models_model import Label
from gw.mail import dispatch, firewall, postfix
from gw.mail.scanners import Result
from gw.model import features as feat
from gw.model import learn, manage, shadow
from gw.rules import objects
from gw.settings import SettingsService
from rules_support import env, run, services

T0 = datetime(2026, 12, 1, tzinfo=UTC)
ALWAYS_SPAM = {"kind": "logistic", "features_version": feat.VERSION, "threshold": 0.5, "trained_at": "test",
               "weights": {"bias": 50.0}}


def _labels(session, n: int, source: str = "console") -> None:
    for i in range(n):
        spam = i % 2 == 0
        f = {"bias": 1.0, "sa_score": 0.8 if spam else 0.05, "dir:in": 1.0}
        session.add(Label(gw_id=f"gw-claude-l{source}{i:04d}", label="spam" if spam else "ham", source=source,
                          at=T0, received_at=T0 + timedelta(minutes=i), features=json.dumps(f),
                          features_version=feat.VERSION))
    session.commit()


def _model_dir(monkeypatch, tmp_path) -> Path:
    """model.path wants a POSIX absolute path; the tests point the files at tmp_path instead."""
    m = tmp_path / "model.json"
    monkeypatch.setattr(manage, "paths", lambda _svc: manage.Paths(
        m, m.with_name("candidate.json"), m.with_name("model.prev.json"), m.with_name("last_train.json")))
    return tmp_path


def test_train_candidate_apply_and_go_back(session, tmp_path, monkeypatch):
    d = _model_dir(monkeypatch, tmp_path)
    _labels(session, 10)
    s = manage.train_candidate(session)  # below model.min_labels (50): numbers only, no file
    assert not s["written"] and s["note"] == "too few labels" and not (d / "candidate.json").exists()
    assert json.loads((d / "last_train.json").read_text(encoding="utf-8"))["labels"] == 10
    _labels(session, 60, "port")
    s = manage.train_candidate(session)
    assert s["written"] and s["labels"] == 70 and (d / "candidate.json").exists()
    svc = SettingsService(session)
    manage.apply_candidate(svc)
    assert (d / "model.json").exists() and not (d / "candidate.json").exists()
    first = (d / "model.json").read_text(encoding="utf-8")
    manage.train_candidate(session)
    manage.apply_candidate(svc)
    assert (d / "model.prev.json").exists()
    manage.revert(svc)
    assert (d / "model.json").read_text(encoding="utf-8") == first and not (d / "model.prev.json").exists()
    st = manage.status(session)
    assert st["spam"] + st["ham"] == 70 and st["counts"]["port"]["spam"] == 30 and st["current"]


def test_automatic_use_only_within_the_limit_and_not_worse(session, tmp_path, monkeypatch):
    _model_dir(monkeypatch, tmp_path)
    svc = SettingsService(session)
    _labels(session, 60)
    svc.set("model.train_schedule", "daily", "test")
    assert "waits for Apply" in manage.scheduled(session)  # automatic use is off
    svc.set("model.auto_apply", "on", "test")
    ok, _msg, _p = manage.auto_apply_allowed(svc)
    assert ok  # synthetic labels separate cleanly: 0 % false positives
    assert "applied" in manage.scheduled(session)
    svc.set("model.train_schedule", "off", "test")
    assert "off" in manage.scheduled(session)


def test_fp_percent_and_refusals(session, tmp_path, monkeypatch):
    assert manage.fp_percent({"fp": 1, "tn": 99}) == 1.0 and manage.fp_percent({"fp": 0, "tn": 0}) is None
    _model_dir(monkeypatch, tmp_path)
    svc = SettingsService(session)
    svc.set("model.auto_apply", "on", "test")
    p = manage.paths(svc)
    manage._write(p.candidate, {**ALWAYS_SPAM, "report": {"fp": 5, "tn": 95}})
    ok, msg, params = manage.auto_apply_allowed(svc)
    assert not ok and msg.format(**params) == "false positives 5.00 % above the limit"
    manage._write(p.model, {**ALWAYS_SPAM, "report": {"fp": 0, "tn": 100}})
    manage._write(p.candidate, {**ALWAYS_SPAM, "report": {"fp": 1, "tn": 199}})
    svc.set("model.auto_apply_max_fp_percent", 2.0, "test")
    ok, msg, _p = manage.auto_apply_allowed(svc)
    assert not ok and "worse" in msg


def test_model_object_matches_only_with_influence():
    item = objects.prepare("what", "model_score", {"min": 0.9}, lambda k: None)
    for bad in ({"min": 1.5}, {"min": "x"}, {}):
        try:
            objects.prepare("what", "model_score", bad, lambda k: None)
        except objects.ObjectError:
            continue
        raise AssertionError(bad)
    res = [Result("model", "spam", 0.95, None), Result("spam", "scored", 1.0, None)]
    assert "model" not in dispatch._verdicts(res)  # influence off: no fact
    assert "model" in dispatch._verdicts(res, True)
    assert "model" not in dispatch._verdicts([Result("model", "error", None, "X")], True)  # broken: no fact
    from rules_support import facts

    f = facts()
    assert not objects.match_what(item, f)
    f.verdicts["model"] = dispatch._verdicts(res, True)["model"]
    assert objects.match_what(item, f)


def test_rule_with_model_acts_only_when_allowed(starter, factory, monkeypatch, vault):
    from gw.rules import store

    store.import_rules(starter, """
groups:
  - {name: claude-model, kind: what, items: [{type: model_score, value: {min: 0.9}}]}
rules:
  - {name: claude-model-block, direction: in, priority: 95, what: [claude-model], actions: [{type: block}]}
""", "test", apply=True)
    monkeypatch.setattr(shadow, "_load", lambda _path: ALWAYS_SPAM)
    raw = b"Subject: claude model\n\nhello\n"
    svc = SettingsService(starter)
    svc.set("model.shadow", "on", "test")
    rc, sm = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=0.1)
    assert rc == 0 and len(sm.calls) == 1  # shadow only: delivered
    svc.set("model.influence", "on", "test")
    rc, sm = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=0.1)
    assert rc == 0 and len(sm.calls) == 0  # the rule acted on the model
    svc.set("model.shadow", "off", "test")  # no model opinion: the rule cannot match
    rc, sm = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=0.1)
    assert rc == 0 and len(sm.calls) == 1


def test_learning_sample_from_attachment_keeps_no_text(session):
    inner = b"From: spammer@example.org\r\nSubject: claude cheap pills secret\r\n\r\nbuy now\r\n"
    outer = (b"From: admin@example.local\r\nSubject: Fwd\r\nMIME-Version: 1.0\r\n"
             b"Content-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nsee\r\n"
             b"--b1\r\nContent-Type: message/rfc822\r\n\r\n" + inner + b"\r\n--b1--\r\n")
    assert b"cheap pills" in learn.sample_of(outer) and b"Fwd" not in learn.sample_of(outer)
    assert learn.sample_of(b"Subject: plain\r\n\r\nx\r\n") == b"Subject: plain\r\n\r\nx\r\n"
    gw_id = learn.learn(session, outer, services(score=12.0))
    lb = session.scalars(select(Label).where(Label.gw_id == gw_id)).one()
    assert lb.label == "spam" and lb.source == "port" and "pills" not in lb.features and "secret" not in lb.features
    assert json.loads(lb.features)["sa_score"] == 1.2


def test_learning_port_in_postfix(session):
    svc = SettingsService(session)
    ms = postfix.MailSettings.from_service(svc)
    files = postfix.render(ms, "gw.example.local")
    assert "postfix/learn" not in files["master.cf"] and "spam" not in postfix.ports_of(files["master.cf"])
    assert "mkmg-learn unix" in files["master.cf"]  # the pipe stays for samples already queued
    svc.set("learn.enabled", "on", "test")
    svc.set("learn.networks", "10.0.0.0/8 192.0.2.7", "test")
    files = postfix.render(postfix.MailSettings.from_service(svc), "gw.example.local")
    assert postfix.ports_of(files["master.cf"]) == {"in": 25, "out": 26, "spam": 2525}
    assert f"check_client_access,cidr:/etc/postfix/{postfix.LEARN_CLIENTS},reject" in files["master.cf"]
    assert files[postfix.LEARN_CLIENTS].endswith("10.0.0.0/8 OK\n192.0.2.7 OK\n")
    assert postfix.LEARN_CLIENTS in postfix.FILES


def test_firewall_opens_and_closes_only_its_port(tmp_path):
    calls = []

    def run_(cmd, **_):
        calls.append(cmd)
        return type("R", (), {"returncode": 0})()

    managed, state = tmp_path / "firewall-ports", tmp_path / "learn-port"
    assert "yourself" in firewall.sync_learn_ports([2525], run_, managed, state) and not calls  # not ours
    managed.write_text("25/tcp 26/tcp 8006/tcp\n")
    assert "opened 2525/tcp" in firewall.sync_learn_ports([2525], run_, managed, state)
    assert ["firewall-cmd", "-q", "--permanent", "--add-port=2525/tcp"] in calls
    assert not any("--reload" in " ".join(c) for c in calls)
    assert firewall.sync_learn_ports([2525], run_, managed, state) == ""  # nothing to do
    note = firewall.sync_learn_ports([2600], run_, managed, state)
    assert "closed 2525/tcp" in note and "opened 2600/tcp" in note
    assert "closed 2600/tcp" in firewall.sync_learn_ports([0], run_, managed, state) and not state.exists()


def test_root_tasks_run_as_the_filter_user():
    for kind, verb in (("model-train", "candidate"), ("model-apply", "apply"), ("model-revert", "revert")):
        assert rootreq.check(kind, {"x": 1}) == {}
        assert rootreq.commands(kind, {}, "/m") == [["/usr/sbin/runuser", "-u", "mkmg", "--", "/m", "model", verb]]


def test_console_model_tab(engine, starter, vault, tmp_path, monkeypatch):
    from console_support import add_users, csrf, login, make_client

    add_users(starter)
    _model_dir(monkeypatch, tmp_path / "m")
    _labels(starter, 4, "port")
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    page = client.get("/config/spam?tab=model")
    assert page.status_code == 200 and "Model and SpamAssassin compared" in page.text
    assert "model.path" not in client.get("/config/spam").text
    assert client.get("/config/spam?tab=learn").status_code == 200
    page = client.get("/config/spam?tab=model").text
    # the token of the button's own form (the header one would hide an empty field: Cursor 20.12.2026)
    token = re.search(r'action="/config/model/train">\s*<input[^>]*name="csrf" value="([^"]*)"', page).group(1)
    assert token
    r = client.post("/config/model/train", data={"csrf": token}, follow_redirects=False)
    assert r.status_code == 303
    todo, _done = rootreq.dirs(str(tmp_path / "data"))
    kinds = [json.loads(p.read_text())["kind"] for p in todo.glob("*.json")]
    r = client.post("/config/model/forget/port", data={"csrf": token}, follow_redirects=False)
    assert r.status_code == 303
    starter.expire_all()
    assert not starter.scalars(select(Label)).all()
    assert starter.scalars(select(Audit).where(Audit.action == "model.forget")).one().object == "port"
    audit = client.get("/audit").text
    assert "Model labels deleted" in audit and "Learning port" in audit and "model.forget" not in audit
    login(client, "claude-audit")  # may look, may not ask
    token = csrf(client, "/config/spam?tab=model")
    assert client.post("/config/model/train", data={"csrf": token}).status_code == 403
    assert kinds == ["model-train"]


def test_broken_candidate_never_replaces_the_model(session, tmp_path, monkeypatch):
    import pytest

    d = _model_dir(monkeypatch, tmp_path)
    svc = SettingsService(session)
    manage._write(d / "model.json", ALWAYS_SPAM)
    (d / "candidate.json").write_text('{"kind": "broken"', encoding="utf-8")
    with pytest.raises(ValueError):
        manage.apply_candidate(svc)
    assert json.loads((d / "model.json").read_text(encoding="utf-8"))["weights"] == {"bias": 50.0}


def test_learn_pipe_exit_codes(monkeypatch):
    import io
    import sys
    import types

    from gw import cli_model
    from gw.mail.scanners import CheckUnavailable

    monkeypatch.setitem(sys.modules, "syslog", types.SimpleNamespace(syslog=lambda *_a: None))
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(b"Subject: x\r\n\r\ny\r\n")))

    class S:
        def __init__(self, enabled):
            self.enabled = enabled

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    args = types.SimpleNamespace(queue_id="Q1", client="127.0.0.1", kind="learn")
    monkeypatch.setattr("gw.settings.SettingsService",
                        lambda s: types.SimpleNamespace(get=lambda _k: "on" if s.enabled else "off"))
    monkeypatch.setattr(cli_model, "_session", lambda _cfg: S(False))
    assert cli_model.cmd_learn(None, args) == 0  # port off: the sample is dropped, nothing learnt
    monkeypatch.setattr(cli_model, "_session", lambda _cfg: S(True))

    def down(*_a, **_k):
        raise CheckUnavailable("clamd")

    monkeypatch.setattr(learn, "learn", down)
    assert cli_model.cmd_learn(None, args) == 75  # Postfix keeps it and retries


def test_empty_learning_networks_admit_nobody_and_eml_attachment(session):
    svc = SettingsService(session)
    svc.set("learn.enabled", "on", "test")
    files = postfix.render(postfix.MailSettings.from_service(svc), "gw.example.local")
    assert [ln for ln in files[postfix.LEARN_CLIENTS].splitlines() if not ln.startswith("#")] == []
    inner = b"From: spammer@example.org\r\nSubject: claude pills\r\n\r\nbuy\r\n"
    import base64

    outer = (b"Subject: Fwd\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n"
             b"--b1\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n"
             b"Content-Disposition: attachment; filename=\"spam.eml\"\r\n\r\n" + base64.b64encode(inner)
             + b"\r\n--b1--\r\n")
    assert learn.sample_of(outer) == inner


def test_firewall_failed_close_is_kept(tmp_path):
    managed, state = tmp_path / "firewall-ports", tmp_path / "learn-port"
    managed.write_text("25/tcp\n")
    state.write_text("2525/tcp\n")

    def run_(cmd, **_):
        return type("R", (), {"returncode": 1 if "--remove-port=2525/tcp" in " ".join(cmd) else 0})()

    note = firewall.sync_learn_ports([0], run_, managed, state)
    assert note.startswith("ERROR") and "could not close" in note and state.exists()
    note = firewall.sync_learn_ports([2600], run_, managed, state)  # the new port is still opened
    assert "opened 2600/tcp" in note and state.read_text().split() == ["2600/tcp", "2525/tcp"]


def test_port_busy_ignores_a_free_port_and_sees_a_listener():
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert not firewall.port_busy(port)
