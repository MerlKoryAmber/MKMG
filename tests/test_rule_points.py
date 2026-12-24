"""ADR-0041: the action "Add points" — with and without SpamAssassin, personal lists, several recipients, console."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from gw.db.models import Recipient
from gw.db.models_rules import ObjectGroup, QuarantineItem, Rule, RuleHit
from gw.mail.scanners import Result
from gw.rules import actions, store, userlists
from gw.rules.engine import RuleError, check_actions, prepare_rule
from gw.settings import SettingsService
from rules_support import add_owner, decide, env, facts, run

OWNER = "cn=u,ou=staff,dc=example,dc=local"
RAW = b"X-Claude-Mark: yes\nSubject: s\n\nx\n"
GROUPS = """
groups:
  - {name: marked, kind: what, items: [{type: header, value: {field: X-Claude-Mark, regex: "yes"}}]}
  - {name: low, kind: what, items: [{type: spam_score, value: {min: 5}}]}
  - {name: high, kind: what, items: [{type: spam_score, value: {min: 10}}]}
  - {name: one, kind: who, items: [{type: email, value: u@example.local}]}
rules:
"""
LIMITS = """
  - {name: High, direction: in, priority: 50, what: [high], actions: [{type: block}]}
  - {name: Low, direction: in, priority: 40, what: [low], actions: [{type: quarantine, kind: spam}]}
"""


def points(value, name="Points", priority=90, more=""):
    return (f"  - {{name: {name}, direction: in, priority: {priority}, what: [marked], {more}"
            f"actions: [{{type: add_points, points: {value}}}]}}\n")


def load(session, *rules):
    store.import_rules(session, GROUPS + "".join(rules) + LIMITS, "test", apply=True)


def marked(**kw):
    f = facts(**kw)
    return type(f)(**{**f.__dict__, "headers": (*f.headers, ("x-claude-mark", "yes"))})


@pytest.fixture
def no_spamassassin(session):
    SettingsService(session).set("checks.spam", "off", "test")


# --- the values ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", [0, 0.04, 10.1, -10.1, 1.25, "5", None, True, float("nan"), float("inf"), 10**400])
def test_bad_points_are_refused(bad):
    with pytest.raises(RuleError):
        check_actions([{"type": "add_points", "points": bad}])


@pytest.mark.parametrize("good", [10, -10, 0.1, -0.1, 2.5, 9.9])
def test_good_points(good):
    assert check_actions([{"type": "add_points", "points": good}])[0].params["points"] == good


@pytest.mark.parametrize("direction", ["out", "both"])
def test_points_only_in_inbound_rules(direction):
    body = {"actions": [{"type": "add_points", "points": 5}]}
    prepare_rule(None, "r", 1, "in", 50, body, {})
    with pytest.raises(RuleError):
        prepare_rule(None, "r", 1, direction, 50, body, {})


def test_names_of_the_objects():
    assert actions.suggested_name({"type": "add_points", "points": 6}) == "add-points-6"
    assert actions.suggested_name({"type": "add_points", "points": -2.5}) == "add-points-minus-2-5"


# --- the decision -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("value,score,final", [
    (4.9, None, "accept"), (5, None, "quarantine"), (9.9, None, "quarantine"), (10, None, "block"),
    (-5, None, "accept"), (2.7, 2.3, "quarantine"), (0.1, 4.9, "quarantine"), (-3, 6.0, "accept"),
    (-3, 14.0, "block"),
])
def test_points_and_thresholds(session, value, score, final):
    load(session, points(value))
    assert decide(session, marked(score=score)).final == final
    # a message the rule does not match: its score is untouched
    assert decide(session, facts(score=score)).final == (
        "accept" if (score or 0) < 5 else "quarantine" if score < 10 else "block")


def test_points_of_several_rules_add_up_and_float_dust_does_not_matter(session):
    assert 8.2 - 3.2 < 5  # what a bare sum would give
    load(session, points(8.2, "A", 90), points(-3.2, "B", 80))
    d = decide(session, marked())
    assert d.final == "quarantine" and d.points == 5.0
    load(session, points(-3.2))
    assert decide(session, marked(score=8.2)).final == "quarantine"
    load(session, points(8, "A", 90), points(-4, "B", 80))
    assert decide(session, marked()).final == "accept"


def test_a_rule_below_the_thresholds_changes_nothing(session):
    load(session, points(10, priority=10))
    d = decide(session, marked())
    assert d.final == "accept" and d.points == 10.0


def test_without_points_a_message_without_a_score_has_none(session):
    load(session, points(5))
    d = decide(session, facts())
    assert d.points is None and facts().spam_score is None


# --- on delivery, SpamAssassin off ----------------------------------------------------------------------------
def _hits(factory, address="u@example.local"):
    with factory() as s:
        return s.scalars(select(RuleHit.action).where(RuleHit.recipient == address).order_by(RuleHit.id)).all()


def _status(factory):
    with factory() as s:
        return dict(s.execute(select(Recipient.address, Recipient.status)).all())


def test_quarantine_by_points_alone(session, factory, monkeypatch, vault, no_spamassassin):
    load(session, points(6))
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local"))
    assert rc == 0 and not sm.calls
    with factory() as s:
        assert s.scalars(select(QuarantineItem)).one().score == 6.0
    assert _hits(factory) == ["add_points:+6.0", "quarantine"]


def test_header_only_when_points_were_added(session, factory, monkeypatch, vault, no_spamassassin):
    load(session, points(-2.5))
    planted = b"X-MKMG-Rule-Score: -99\n" + RAW
    rc, sm = run(factory, monkeypatch, vault, planted, env("u@example.local"))
    body = sm.calls[0][1]
    assert rc == 0 and b"X-MKMG-Rule-Score: -2.5\n" in body and b"-99" not in body and b"Points" not in body
    rc, sm = run(factory, monkeypatch, vault, planted.replace(b"yes", b"no"), env("w@example.local"))
    assert rc == 0 and b"X-MKMG-Rule-Score" not in sm.calls[0][1]


def test_points_of_one_recipient_do_not_touch_the_other(session, factory, monkeypatch, vault, no_spamassassin):
    load(session, points(3, more="to: [one], "))
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local", "v@example.local"))
    assert rc == 0
    got = {c[c.index("--") + 1]: b"X-MKMG-Rule-Score: +3.0" in b for c, b in sm.calls}
    assert got == {"u@example.local": True, "v@example.local": False}


def test_score_in_the_subject_includes_the_points(session, factory, monkeypatch, vault, no_spamassassin):
    load(session, points(3), '  - {name: Tag, direction: in, priority: 80, '
                             'actions: [{type: subject_tag, tag: "[__SCORE__]"}]}\n')
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local"))
    assert rc == 0 and b"Subject: [3.0] s" in sm.calls[0][1]


def test_the_copy_as_changed_shows_the_same_score(session, factory, monkeypatch, vault, no_spamassassin):
    load(session, points(3), '  - {name: Tag, direction: in, priority: 80, actions: [{type: subject_tag, '
                             'tag: "[__SCORE__]"}, {type: bcc, to: arc@example.local, original: false}]}\n')
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local"))
    got = {c[c.index("--") + 1]: b"Subject: [3.0] s" in b for c, b in sm.calls}
    assert rc == 0 and got == {"arc@example.local": True, "u@example.local": True}


def test_quarantine_keeps_the_score_of_each_recipient(session, factory, monkeypatch, vault, no_spamassassin):
    load(session, points(6), points(2, "More", 85, "to: [one], "))
    rc, _sm = run(factory, monkeypatch, vault, RAW, env("v@example.local", "u@example.local"))
    with factory() as s:
        got = dict(s.execute(select(QuarantineItem.recipient, QuarantineItem.score)).all())
    assert rc == 0 and got == {"u@example.local": 8.0, "v@example.local": 6.0}


def test_a_retry_after_a_failed_delivery(session, factory, monkeypatch, vault, no_spamassassin):
    from rules_support import Sendmail

    load(session, points(3, more="to: [one], "))
    who = env("u@example.local", "v@example.local")
    rc, sm = run(factory, monkeypatch, vault, RAW, who, sm=Sendmail(fail_on=2))
    assert rc == 75 and len(sm.calls) == 2
    done = sm.rcpts()[0]
    rc, sm = run(factory, monkeypatch, vault, RAW, who)
    assert rc == 0 and len(sm.calls) == 1 and sm.rcpts()[0] != done
    assert _hits(factory) == ["add_points:+3.0"]


def test_export_and_import_change_nothing(session):
    load(session, points(-2.5))
    text = store.export_rules(session)
    assert "add_points" in text
    store.import_rules(session, text, "test", apply=True)
    assert store.export_rules(session) == text


# --- personal lists are stronger ------------------------------------------------------------------------------
@pytest.mark.parametrize("spam", ["on", "off"])
@pytest.mark.parametrize("kind,value,status,used", [
    ("welcome", 10, "delivered", "add_points:+10.0:list"), ("block", -10, "blocked", "add_points:-10.0:list")])
def test_the_personal_list_decides_whatever_the_points(session, factory, monkeypatch, vault, spam, kind, value,
                                                       status, used):
    SettingsService(session).set("checks.spam", spam, "test")
    # many rules: together they would outweigh the 100 of the list
    load(session, *(points(value, f"P{i}", 99 - i) for i in range(15)))
    add_owner(session, "u@example.local", OWNER)
    userlists.add(session, OWNER, kind, "a@example.org", "test")
    rc, sm = run(factory, monkeypatch, vault, RAW, env("u@example.local", "v@example.local"))
    assert rc == 0
    got = _status(factory)
    assert got["u@example.local"] == status
    assert got["v@example.local"] == ("blocked" if value > 0 else "delivered")  # no list: the points decide
    assert used in _hits(factory) and not any(b"Rule-Score" in b for c, b in sm.calls if "u@example.local" in c)


def test_a_failed_spam_check_counts_from_zero(session, factory, monkeypatch, vault):
    from gw.mail import checks
    from gw.mail import filter as mfilter
    from rules_support import Sendmail, services

    load(session, points(6))
    ok = services()
    broken = checks.Services(clamav=ok.clamav,
                             spamassassin=lambda raw, t, m: Result("spam", "not_checked", detail="too large"))
    sm = Sendmail()
    monkeypatch.setattr(mfilter.subprocess, "run", sm)
    rc = mfilter.run(factory, env("u@example.local"), RAW, emit=lambda _: None, services=broken,
                     vault=lambda: vault)
    assert rc == 0 and not sm.calls and _status(factory) == {"u@example.local": "quarantined"}


# --- console --------------------------------------------------------------------------------------------------
@pytest.fixture
def client(engine, session, vault, tmp_path):
    from console_support import add_users, login, make_client

    add_users(session)
    c, _host = make_client(engine, vault, tmp_path)
    login(c, "claude-admin")
    return c


def test_console_object_rule_warning_and_tracking(client, session, factory, monkeypatch, vault, no_spamassassin):
    from console_support import csrf, save_rule

    load(session, points(1, priority=30))
    token = csrf(client, "/objects/action")
    page = client.get("/objects/action").text
    assert 'name="points"' in page
    s = SettingsService(session)
    low, mid, high = (f"{s.get('spam.threshold_' + k):g}" for k in ("low", "mid", "high"))
    assert (f"Thresholds now: low {low}, medium {mid}, high {high}." in page
            or f"Пороги сейчас: низкий {low}, средний {mid}, высокий {high}." in page)
    for typed in ("0", "11", "", "abc", "1.25", "nan"):
        r = client.post("/objects/action", data={"csrf": token, "name": "claude-p", "type": "add_points",
                                                 "points": typed}, follow_redirects=False)
        assert r.status_code == 400 and (
            "Points: a number from −10" in r.text or "Баллы: число от −10" in r.text), typed
    r = client.post("/objects/action", data={"csrf": token, "name": "claude-p", "type": "add_points",
                                             "points": "−2,5"}, follow_redirects=False)
    assert r.status_code == 303, r.text[:300]
    session.expire_all()
    g = session.scalars(select(ObjectGroup).where(ObjectGroup.name == "claude-p")).one()
    assert g.items[0].value == {"points": -2.5}
    rule = session.scalars(select(Rule).where(Rule.name == "Points")).one()
    text = client.get(f"/rules?id={rule.id}").text
    assert "High, Low" in text  # it stands below both thresholds
    low = session.scalars(select(Rule).where(Rule.name == "Low")).one()
    assert "High, Low" not in client.get(f"/rules?id={low.id}").text
    r = save_rule(client, low.id, direction="both", add=[("actions", "claude-p")])
    assert r.status_code == 400  # not an inbound rule
    load(session, points(6))
    session.expire_all()
    rule = session.scalars(select(Rule).where(Rule.name == "Points")).one()
    assert "High, Low" not in client.get(f"/rules?id={rule.id}").text
    # rules that are off or for outbound mail are not in the warning
    more = ('  - {name: Unused, direction: in, priority: 99, enabled: false, what: [low], actions: [{type: block}]}\n'
            '  - {name: Out, direction: out, priority: 98, what: [low], actions: [{type: block}]}\n')
    load(session, points(6), more)
    session.expire_all()
    rule = session.scalars(select(Rule).where(Rule.name == "Points")).one()
    detail = client.get(f"/rules?id={rule.id}&part=1").text
    assert "come too late" not in detail and "уже сравнили" not in detail
    rc, _sm = run(factory, monkeypatch, vault, RAW, env("u@example.local"))
    with factory() as s:
        gw_id = s.scalars(select(RuleHit.gw_id)).first()
    card = client.get(f"/tracking/{gw_id}").text
    assert rc == 0 and "add_points" not in card and ("Add points: +6.0" in card or "Добавить баллы: +6.0" in card)


def test_labels():
    from gw.web import labels

    assert labels.rule_action("add_points:-2.5", "ru") == "Добавить баллы: −2.5"
    assert "личный список" in labels.rule_action("add_points:+6.0:list", "ru")
    assert labels.rule_action("score-100", "en") == "Spam score: −100"
