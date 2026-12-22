"""Statistics are counted by the database over every row of the period (they used to stop at 200 000 rows)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from gw.db.models import Message, Recipient, Verdict
from gw.settings import SettingsService
from gw.web import pages_kam, pages_model, stats

T1 = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
T0 = T1 - timedelta(days=2)


def add(session, gw_id, at=T1 - timedelta(hours=1), direction="in", sender="A@Example.org",
        rcpts=(("u@example.local", "delivered"),), verdicts=(), size=100):
    session.add(Message(gw_id=gw_id, received_at=at, port=25 if direction == "in" else 26, direction=direction,
                        env_from=sender, size=size,
                        recipients=[Recipient(address=a, status=s) for a, s in rcpts]))
    session.flush()
    session.add_all(Verdict(gw_id=gw_id, source=s, result=r, score=n, detail=d, at=at) for s, r, n, d in verdicts)
    session.commit()


@pytest.fixture()
def mail(session):
    SettingsService(session).set("rules.timezone", "Asia/Kolkata", "test")  # half an hour off
    low = SettingsService(session).get("spam.threshold_low")
    add(session, "gw-1", verdicts=[("spam", "scored", low, None), ("antivirus", "clean", None, None)])
    add(session, "gw-2", datetime(2026, 12, 21, 18, 29, 59, 900000, UTC), sender="a@example.org",
        rcpts=(("u@example.local", "blocked"), ("U@example.local", "quarantined")),
        verdicts=[("spam", "scored", low - 0.1, None), ("antivirus", "virus", None, "Eicar")])
    add(session, "gw-3", datetime(2026, 12, 21, 18, 30, tzinfo=UTC), "out", "u@example.local",
        (("x@Example.net", "delivered"),), [("spam", "scored", -1.0, None), ("antivirus", "virus", None, "")])
    add(session, "gw-4", sender="", size=None, verdicts=[("spam", "error", None, None)])
    add(session, "gw-old", T0 - timedelta(seconds=1), verdicts=[("antivirus", "virus", None, "Old")])
    add(session, "gw-new", T1 + timedelta(seconds=1), verdicts=[("antivirus", "virus", None, "New")])
    return session


def test_totals(mail):
    assert stats.totals(mail, T0, T1) == {
        "messages": 4, "in": 3, "out": 1, "bytes": 300, "delivered": 3, "blocked": 1, "quarantined": 1,
        "held": 0, "pending": 0, "spam": 1, "virus": 2}


def test_totals_of_an_empty_period(session):
    assert set(stats.totals(session, T0, T1).values()) == {0}


def test_hours_and_days_are_those_of_the_console_time_zone(mail):
    hours = {h["hour"]: (h["in"], h["out"], h["total"]) for h in stats.hourly(mail, T0, T1) if h["total"]}
    assert hours == {"16": (2, 0, 2), "23": (1, 0, 1), "00": (0, 1, 1)}  # 11:00, 18:29:59.9, 18:30 UTC
    days = {str(d["day"]): (d["in"], d["out"], d["total"]) for d in stats.daily(mail, T0, T1)}
    assert days == {"2026-12-20": (0, 0, 0), "2026-12-21": (1, 0, 1), "2026-12-22": (2, 1, 3)}


def test_top(mail):
    assert stats.top(mail, "sender", T0, T1) == [("a@example.org", 2), ("<>", 1), ("u@example.local", 1)]
    assert stats.top(mail, "sender", T0, T1, 1) == [("a@example.org", 2)]
    assert stats.top(mail, "sender", T0, T1, direction="out") == [("u@example.local", 1)]
    assert stats.top(mail, "receiver", T0, T1) == [("u@example.local", 4), ("x@example.net", 1)]
    assert stats.top(mail, "domain", T0, T1) == [("example.org", 3), ("<>", 1), ("example.net", 1)]
    assert stats.top(mail, "domain", T0, T1, direction="in") == [("example.org", 3), ("<>", 1)]


def test_scores_and_viruses(mail):
    rows = dict(stats.spam_scores(mail, T0, T1))
    assert rows.pop("< 0") == 1 and list(rows)[-1] == "20+" and sum(rows.values()) == 2
    assert rows["2–3"] == 1 and rows["3–4"] == 1  # the lower threshold is 3
    assert stats.viruses(mail, T0, T1) == [("?", 1), ("Eicar", 1)]


def test_the_ends_of_the_period_belong_to_it(session):
    for i, at in enumerate((T0 - timedelta(microseconds=1), T0, T1, T1 + timedelta(microseconds=1))):
        add(session, f"gw-{i}", at)
    assert stats.totals(session, T0, T1)["messages"] == 2


def test_a_quarter_of_an_hour_zone_and_the_change_of_clocks(session):
    s = SettingsService(session)
    s.set("rules.timezone", "Asia/Kathmandu", "test")  # +5:45
    add(session, "gw-1", datetime(2026, 12, 21, 18, 14, 59, tzinfo=UTC))
    add(session, "gw-2", datetime(2026, 12, 21, 18, 15, tzinfo=UTC))
    assert {h["hour"]: h["total"] for h in stats.hourly(session, T0, T1) if h["total"]} == {"23": 1, "00": 1}
    s.set("rules.timezone", "America/New_York", "test")  # 1 November 2026: 01:30 comes twice
    add(session, "gw-3", datetime(2026, 11, 1, 5, 30, tzinfo=UTC))
    add(session, "gw-4", datetime(2026, 11, 1, 6, 30, tzinfo=UTC))
    a, b = datetime(2026, 11, 1, 4, tzinfo=UTC), datetime(2026, 11, 2, 4, 59, tzinfo=UTC)
    assert {h["hour"]: h["total"] for h in stats.hourly(session, a, b) if h["total"]} == {"01": 2}
    assert [d["total"] for d in stats.daily(session, a, b)] == [2]


def test_only_a_score_that_was_given_is_in_the_distribution(session):
    add(session, "gw-1", verdicts=[("spam", "not_checked", 5.0, None)])
    assert sum(n for _k, n in stats.spam_scores(session, T0, T1)) == 0


def test_exactly_at_the_threshold_and_older_than_the_period(session):
    now = datetime.now(UTC)
    s = SettingsService(session)
    low, mid = s.get("spam.threshold_low"), s.get("spam.threshold_mid")
    for name, at, sa, kam, says in (("up", now, mid - 2, 2.0, "ham"), ("down", now, mid, -1.0, "spam"),
                                    ("low", now, low, 0.0, "ham"), ("old", now - timedelta(days=8), 9.0, 9.0, "spam")):
        add(session, f"gw-{name}", at, verdicts=[
            ("spam", "scored", sa, None), ("kam", "scored", kam, None), ("model", says, 0.5, None)])
    k, m = pages_kam.compare(session, 7), pages_model.compare(session, 7)
    assert (k["total"], k["over"], k["added"], k["removed"]) == (3, 1, 1, 1)
    assert {r["gw_id"]: r["kind"] for r in k["recent"]} == {"gw-up": "added", "gw-down": "removed"}
    assert (m["total"], m["both"], m["sa_only"]) == (3, 1, 2)


def test_every_row_is_counted(session):
    n = 200_005
    seq = f"with recursive i(n) as (select 1 union all select n + 1 from i where n < {n}) "
    at = "2026-12-22 11:00:00.000000"
    session.execute(text(f"insert into messages (gw_id, received_at, port, direction, env_from, size) {seq}"
                         f"select 'gw-' || n, '{at}', 25, 'in', 'a@example.org', 1 from i"))
    session.execute(text(f"insert into recipients (gw_id, address, status) {seq}"
                         "select 'gw-' || n, 'u@example.local', 'delivered' from i"))
    for source, result, score in (("antivirus", "virus", "null"), ("spam", "scored", "9"), ("kam", "scored", "1"),
                                  ("model", "spam", "1")):
        session.execute(text(f"insert into verdicts (gw_id, source, result, score, detail, at) {seq}"
                             f"select 'gw-' || n, '{source}', '{result}', {score}, 'x', '{at}' from i"))
    session.commit()
    t = stats.totals(session, T0, T1)
    assert (t["messages"], t["bytes"], t["delivered"], t["spam"], t["virus"]) == (n,) * 5
    assert sum(h["total"] for h in stats.hourly(session, T0, T1)) == n
    assert stats.top(session, "sender", T0, T1) == [("a@example.org", n)]
    assert stats.top(session, "receiver", T0, T1) == [("u@example.local", n)]
    assert stats.top(session, "domain", T0, T1) == [("example.org", n)]
    assert dict(stats.spam_scores(session, T0, T1))["8–10"] == n and stats.viruses(session, T0, T1) == [("x", n)]
    days = (datetime.now(UTC) - T0).days + 1
    assert pages_kam.compare(session, days)["total"] == n
    assert pages_model.compare(session, days)["total"] == n


def test_the_kam_and_model_comparisons(session):
    now = datetime.now(UTC) - timedelta(hours=1)
    s = SettingsService(session)
    low, mid = s.get("spam.threshold_low"), s.get("spam.threshold_mid")
    cases = [  # spam score, kam (result, score), model (result, score)
        ("a", mid - 1, ("scored", 2.0), ("spam", 0.9)),
        ("b", mid + 1, ("scored", -2.0), ("ham", 0.1)),
        ("c", mid + 1, ("scored", 1.0), ("spam", 0.9)),
        ("d", low - 1, ("error", None), ("spam", 0.9)),
        ("e", None, ("scored", 9.0), ("ham", 0.1)),
        ("f", low - 1, ("scored", 0.0), ("error", None)),
    ]
    for name, sa, kam, model in cases:
        add(session, f"gw-{name}", now, verdicts=[
            ("spam", "scored" if sa is not None else "error", sa, None), ("kam", *kam, None), ("model", *model, None)])
    add(session, "gw-out", now, "out", verdicts=[("spam", "scored", 0.0, None), ("kam", "scored", 99.0, None)])
    add(session, "gw-alone", now, verdicts=[("model", "spam", 0.9, None)])  # no SpamAssassin row at all
    k = pages_kam.compare(session, 7)
    assert {x: k[x] for x in ("total", "errors", "over", "added", "removed")} == {
        "total": 4, "errors": 1, "over": 2, "added": 1, "removed": 1}
    assert [(r["gw_id"], r["kind"], r["sa"], r["kam"]) for r in k["recent"]] == [
        ("gw-b", "removed", mid + 1, -2.0), ("gw-a", "added", mid - 1, 2.0)]
    m = pages_model.compare(session, 7)
    assert {x: m[x] for x in ("both", "neither", "model_only", "sa_only", "errors", "total")} == {
        "both": 2, "neither": 1, "model_only": 2, "sa_only": 1, "errors": 1, "total": 6}
    assert [(r["gw_id"], r["kind"], r["sa"]) for r in m["recent"]] == [
        ("gw-alone", "model_only", None), ("gw-d", "model_only", low - 1), ("gw-b", "sa_only", mid + 1)]
    assert len(pages_kam.compare(session, 7, 1)["recent"]) == 1 == len(pages_model.compare(session, 7, 1)["recent"])
