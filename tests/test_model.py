"""Stage 7 (ADR-0015): labels from people's actions, a pure-Python model, shadow only."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from gw.db.models import Message, Verdict
from gw.db.models_model import Label
from gw.db.models_rules import ActionLog
from gw.mail import dispatch
from gw.mail.scanners import Result
from gw.model import features as feat
from gw.model import labels, logistic, shadow
from gw.settings import SettingsService
from rules_support import env, run

T0 = datetime(2026, 12, 1, tzinfo=UTC)


def _msg(session, n: int, score: float, tests: str, at: datetime) -> str:
    gw_id = f"gw-claude-{n:04d}"
    session.add(Message(gw_id=gw_id, port=25, direction="in", size=2000 + n, received_at=at))
    session.flush()
    session.add_all([Verdict(gw_id=gw_id, source="spam", result="scored", score=score, detail=tests),
                     Verdict(gw_id=gw_id, source="mime", result="ok"),
                     Verdict(gw_id=gw_id, source="antivirus", result="clean")])
    return gw_id


def _act(session, gw_id, action, actor="admin", kind="spam"):
    session.add(ActionLog(actor=actor, action=action, gw_id=gw_id, recipient="u@example.local",
                          detail=f"{kind}; item 1"))


def test_features_carry_no_message_text_and_ignore_the_model_itself():
    f = feat.build([("spam", "scored", 7.5, "BAYES_99, URIBL_BLACK,<script>"), ("mime", "ok", None, None),
                    ("model", "spam", 0.9, "x"), ("subject", "Hello secret", None, None)], 5000, "in")
    assert f["sa_score"] == 0.75 and f["sa:BAYES_99"] == 1.0 and f["sa:URIBL_BLACK"] == 1.0
    assert not any("script" in k or "secret" in k.lower() or k.startswith("model") for k in f)


def test_labels_from_human_actions_only_and_idempotent(session):
    a = _msg(session, 1, 6.0, "BAYES_99", T0)
    b = _msg(session, 2, 5.5, "HTML_MESSAGE", T0 + timedelta(minutes=1))
    c = _msg(session, 3, 5.0, "X", T0 + timedelta(minutes=2))
    d = _msg(session, 4, 9.0, "X", T0 + timedelta(minutes=3))
    _act(session, a, "delete")                   # spam
    _act(session, b, "release")                  # ham: a false positive
    _act(session, c, "expire", actor="system")   # silence is not a label
    _act(session, d, "release", kind="virus")    # not a spam item
    e = _msg(session, 5, 7.0, "X", T0 + timedelta(minutes=4))
    _act(session, e, "delete", actor="system")   # not a person
    _act(session, "gw-claude-gone", "delete")    # message already purged
    session.commit()
    got = labels.collect(session)
    assert (got.added, got.changed, got.skipped) == (2, 0, 1)
    rows = {lb.gw_id: lb.label for lb in session.scalars(select(Label))}
    assert rows == {a: "spam", b: "ham"}
    assert labels.collect(session).added == 0  # idempotent
    _act(session, a, "release", actor="portal:u")  # the latest human action wins
    session.commit()
    assert labels.collect(session).changed == 1
    assert session.scalars(select(Label).where(Label.gw_id == a)).one().label == "ham"
    old = session.scalars(select(Label).where(Label.gw_id == b)).one()
    old.source = "portal:owner@example.local"  # a row written before the source became a kind
    session.commit()
    assert labels.collect(session).changed == 1 and old.source == "console"
    stored = json.loads(session.scalars(select(Label).where(Label.gw_id == b)).one().features)
    assert stored["sa:HTML_MESSAGE"] == 1.0


def _synthetic(n: int):
    rows = []
    for i in range(n):
        spam = i % 3 != 0
        f = {"bias": 1.0, "sa_score": (6.0 if spam else 1.0) / 10, ("sa:BAYES_99" if spam else "sa:ALL_TRUSTED"): 1.0}
        rows.append((f, 1 if spam else 0))
    return rows


def test_fit_reports_raw_holdout_numbers_on_the_latest_part():
    model, report = logistic.fit(_synthetic(50))
    assert model is not None and (report.labels, report.train, report.holdout) == (50, 40, 10)
    assert report.tp + report.fp + report.tn + report.fn == 10
    assert report.fp == 0 and report.fn == 0  # separable data
    assert "(false positives) 0" in " ".join(report.lines())
    assert logistic.fit(_synthetic(50))[0]["weights"] == model["weights"]  # deterministic


def test_fit_refuses_too_few_labels_or_one_class():
    assert logistic.fit(_synthetic(10))[0] is None
    one = [({"bias": 1.0}, 1)] * 40
    model, report = logistic.fit(one)
    assert model is None and report.labels == 40


def test_save_load_and_bad_files(tmp_path):
    model, _ = logistic.fit(_synthetic(30))
    p = tmp_path / "m.json"
    logistic.save(model, p)
    assert logistic.load(p)["weights"] == model["weights"]
    p.write_text(json.dumps({**model, "features_version": 999}))
    with pytest.raises(ValueError):
        logistic.load(p)


def test_shadow_off_by_default_and_errors_never_raise(session, tmp_path, monkeypatch):
    res = [Result("spam", "scored", 8.0, "BAYES_99")]
    assert shadow.verdict(session, res, 100, "in") is None
    s = SettingsService(session)
    s.set("model.shadow", "on", "test")
    s.set("model.path", "/nonexistent/model.json", "test")
    v = shadow.verdict(session, res, 100, "in")
    assert v.source == "model" and v.result == "error" and v.score is None


def test_shadow_writes_verdict_and_header_but_never_changes_the_decision(starter, factory, monkeypatch, vault,
                                                                         tmp_path):
    model, _ = logistic.fit(_synthetic(30))
    p = tmp_path / "model.json"
    logistic.save(model, p)
    monkeypatch.setattr(shadow, "_load", lambda _path: logistic.load(p))
    raw = b"Subject: claude spam\n\nbuy now\n"
    rc_off, sm_off = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=9.5)
    SettingsService(starter).set("model.shadow", "on", "test")
    rc_on, sm_on = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=9.5)
    assert rc_off == rc_on == 0
    assert len(sm_off.calls) == len(sm_on.calls)  # same decision (spam high: blocked, no delivery)
    rc, sm = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=0.1)
    assert rc == 0 and b"X-MKMG-Model: " in sm.calls[0][1] and b"shadow" in sm.calls[0][1]
    with factory() as s:
        got = s.scalars(select(Verdict).where(Verdict.source == "model")).all()
        assert len(got) == 2 and all(v.result in ("spam", "ham") for v in got)


def test_rules_never_see_the_model():
    verdicts = dispatch._verdicts([Result("model", "spam", 0.99, None), Result("spam", "scored", 1.0, None)])
    assert "model" not in verdicts and "spam" in verdicts


def test_label_source_is_a_kind_never_an_address(session):
    a = _msg(session, 11, 6.0, "X", T0)
    b = _msg(session, 12, 6.0, "X", T0 + timedelta(minutes=1))
    c = _msg(session, 13, 6.0, "X", T0 + timedelta(minutes=2))
    _act(session, a, "release", actor="portal:owner@example.local")
    _act(session, b, "delete", actor="link:victim@example.local")
    _act(session, c, "delete", actor="admin")
    session.commit()
    labels.collect(session)
    got = {lb.gw_id: lb.source for lb in session.scalars(select(Label))}
    assert got == {a: "portal", b: "link", c: "console"}
    assert not any("@" in (lb.source + lb.features) for lb in session.scalars(select(Label)))


@pytest.mark.parametrize("weights", [{"bias": float("nan")}, {"bias": float("inf")}, {"bias": "1"}, {"bias": True}])
def test_non_finite_weights_are_a_broken_file(tmp_path, weights):
    model, _ = logistic.fit(_synthetic(30))
    p = tmp_path / "m.json"
    p.write_text(json.dumps({**model, "weights": weights}).replace("NaN", "NaN"))
    with pytest.raises(ValueError):
        logistic.load(p)


def test_holdout_share_is_rounded():
    _model, report = logistic.fit(_synthetic(21))
    assert (report.train, report.holdout) == (17, 4)  # round(4.2) = 4
    _model, report = logistic.fit(_synthetic(23))
    assert (report.train, report.holdout) == (18, 5)  # round(4.6) = 5


def test_model_calling_spam_never_stops_a_clean_message(starter, factory, monkeypatch, vault, tmp_path):
    always_spam = {"kind": "logistic", "features_version": feat.VERSION, "threshold": 0.5,
                   "trained_at": "test", "weights": {"bias": 50.0}}
    monkeypatch.setattr(shadow, "_load", lambda _path: always_spam)
    raw = b"Subject: claude clean\n\nhello\n"
    rc_off, sm_off = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=0.1)
    SettingsService(starter).set("model.shadow", "on", "test")
    rc_on, sm_on = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=0.1)
    assert rc_off == rc_on == 0 and len(sm_off.calls) == len(sm_on.calls) == 1
    assert b"X-MKMG-Model: spam 1.000 shadow" in sm_on.calls[0][1]


def test_rules_do_not_see_planted_mkmg_headers(session, factory, monkeypatch, vault):
    from gw.rules import store

    store.import_rules(session, """
groups:
  - {name: claude-forged, kind: what, items: [{type: header, value: {field: X-MKMG-Model, regex: spam}}]}
rules:
  - {name: claude-block-forged, direction: in, priority: 90, what: [claude-forged], actions: [{type: block}]}
""", "test", apply=True)
    raw = b"X-MKMG-Model: spam 0.999 shadow\nSubject: claude forged\n\nhello\n"
    rc, sm = run(factory, monkeypatch, vault, raw, env("u@example.local"), score=0.1)
    assert rc == 0 and len(sm.calls) == 1 and b"0.999" not in sm.calls[0][1]
