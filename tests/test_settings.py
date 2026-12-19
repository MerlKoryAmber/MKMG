from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from gw.db.models import Audit, Setting
from gw.settings import REGISTRY, SettingError, SettingsService


def test_default_without_row(session):
    svc = SettingsService(session)
    assert svc.get("quarantine.retention_days") == 7
    assert svc.is_default("quarantine.retention_days")
    assert session.scalars(select(Setting)).all() == []


def test_value_from_db_overrides_default(session):
    svc = SettingsService(session)
    svc.set("quarantine.retention_days", "14", actor="test")
    assert svc.get("quarantine.retention_days") == 14
    assert not svc.is_default("quarantine.retention_days")


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        ("quarantine.retention_days", "0"),      # below min
        ("quarantine.retention_days", "366"),    # above max
        ("quarantine.retention_days", "7.5"),    # not an int
        ("quarantine.retention_days", "seven"),  # not a number
        ("spam.threshold_high", "101"),
        ("ui.default_language", "de"),           # not a choice
    ],
)
def test_out_of_range_rejected_and_nothing_written(session, key, bad):
    svc = SettingsService(session)
    with pytest.raises(SettingError):
        svc.set(key, bad, actor="test")
    assert session.get(Setting, key) is None
    assert session.scalars(select(Audit)).all() == []


def test_unknown_key_rejected(session):
    with pytest.raises(SettingError):
        SettingsService(session).get("no.such.key")


def test_change_is_audited_with_old_and_new(session):
    svc = SettingsService(session)
    svc.set("check.timeout_seconds", 30, actor="alice")
    svc.set("check.timeout_seconds", 45, actor="bob")
    rows = session.scalars(select(Audit).order_by(Audit.id)).all()
    assert [(r.actor, r.object, r.old_value, r.new_value) for r in rows] == [
        ("alice", "check.timeout_seconds", None, "30"),
        ("bob", "check.timeout_seconds", "30", "45"),
    ]


def test_corrupt_stored_value_falls_back_to_default(session):
    session.add(Setting(key="check.timeout_seconds", value=json.dumps(99999), updated_by="manual"))
    session.commit()
    assert SettingsService(session).get("check.timeout_seconds") == 60


def test_every_default_is_valid():
    for d in REGISTRY.values():
        assert d.coerce(d.default) == d.default, d.key


def test_spam_defaults_match_plan():
    # PLAN.md §5.4 starting set: 3 / 5 / 10.
    assert (REGISTRY["spam.threshold_low"].default, REGISTRY["spam.threshold_mid"].default,
            REGISTRY["spam.threshold_high"].default) == (3.0, 5.0, 10.0)


def test_thresholds_must_keep_order(session):
    svc = SettingsService(session)
    with pytest.raises(SettingError):
        svc.set("spam.threshold_low", 50, actor="test")      # low above high (10)
    with pytest.raises(SettingError):
        svc.set("spam.threshold_high", 4, actor="test")      # high below mid (5)
    assert session.scalars(select(Audit)).all() == []
    svc.set("spam.threshold_high", 12, actor="test")         # still ordered
    svc.set("spam.threshold_mid", 12, actor="test")          # equal is allowed
    assert svc.get("spam.threshold_mid") == 12


def test_stored_invalid_is_flagged(session):
    svc = SettingsService(session)
    assert not svc.stored_invalid("check.timeout_seconds")
    session.add(Setting(key="check.timeout_seconds", value=json.dumps(99999), updated_by="manual"))
    session.commit()
    assert svc.stored_invalid("check.timeout_seconds")
    svc.set("check.timeout_seconds", 30, actor="test")
    assert not svc.stored_invalid("check.timeout_seconds")
