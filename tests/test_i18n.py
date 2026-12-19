from gw.i18n import CODE_MSGIDS, RU, tr
from gw.settings import REGISTRY


def _msgids():
    for d in REGISTRY.values():
        yield d.label
        yield d.hint
        if d.unit:
            yield d.unit
    yield from CODE_MSGIDS


def test_every_setting_string_has_russian():
    missing = [m for m in _msgids() if not RU.get(m, "").strip()]
    assert missing == []


def test_no_orphan_russian_strings():
    used = set(_msgids())
    assert sorted(set(RU) - used) == []


def test_english_is_msgid_and_unknown_lang_falls_back():
    assert tr("Check timeout", "en") == "Check timeout"
    assert tr("Check timeout", "ru") == "Таймаут проверки"
    assert tr("Check timeout", "de") == "Check timeout"
