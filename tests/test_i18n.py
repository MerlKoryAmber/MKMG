"""Every interface string has a Russian translation, and the catalog has no orphans (PLAN.md §4.1).

msgids come from: the settings registry; ``_()`` / ``ngettext()`` in the templates and ``tr("...")`` in the
web code (Babel extraction, as ``pybabel extract`` does); labels kept in tables (menu, roles, object types…).
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path

from babel.messages.extract import extract_from_dir

from gw.i18n import CODE_MSGIDS, RU, tr
from gw.settings import REGISTRY

SRC = Path(resources.files("gw"))


def table_msgids():
    from gw.web import (
        auth,
        core,
        nav,
        pages_config,
        pages_filter,
        pages_kam,
        pages_objects,
        pages_quarantine,
        pages_stats,
    )

    yield from pages_filter.QKIND_LABELS.values()

    for n in nav.TREE:
        yield n.label
        for c in n.children:
            yield c.label
    yield from core.FLASH.values()
    yield from auth.ROLE_LABELS.values()
    yield from pages_objects.TYPE_LABELS.values()
    yield from pages_objects.KINDS.values()
    yield from pages_objects.DAYS
    for _k, label, hint in pages_objects.ACTIONS:
        yield label
        yield hint
    for title, tabs, _apply in pages_config.PAGES.values():
        yield title
        for _t, label, _keys in tabs:
            yield label
    yield from pages_config.CHOICE_LABELS.values()
    yield from pages_quarantine.TITLES.values()
    yield from pages_kam.CHANNEL_NAMES.values()
    yield from pages_kam.SHOW.values()
    yield from pages_quarantine.LIST_TITLES.values()
    yield from pages_stats.TITLES.values()
    from gw.web import setting_forms

    for cols in setting_forms.COLUMNS.values():
        yield from (label for label, _kind in cols)


def extracted_msgids():
    method_map = [("web/templates/**.html", "jinja2"), ("**.py", "python")]
    # refusals shown in the console carry their console text as the 2nd argument (``ui``)
    keywords = {"_": None, "gettext": None, "ngettext": (1, 2), "tr": (1,), "AuthError": (2,),
                "SettingError": (2,), "QuarantineError": (1,), "RuleError": (1,), "N_": None}
    for _file, _line, msg, _comments, _ctx in extract_from_dir(
            str(SRC), method_map=method_map, keywords=keywords,
            options_map={"web/templates/**.html": {"extensions": "jinja2.ext.i18n"}}):
        for m in (msg if isinstance(msg, tuple) else (msg,)):
            if m and any(c.isalpha() for c in m):  # separators such as ", " are not interface text
                yield m


def all_msgids() -> set[str]:
    out = set(CODE_MSGIDS)
    for d in REGISTRY.values():
        out |= {d.label, d.hint} | ({d.unit} if d.unit else set())
    out |= set(table_msgids()) | set(extracted_msgids())
    return {m for m in out if m}


def test_every_interface_string_has_russian():
    missing = sorted(m for m in all_msgids() if not RU.get(m, "").strip())
    assert missing == []


def test_no_orphan_russian_strings():
    assert sorted(set(RU) - all_msgids()) == []


def test_english_is_msgid_and_unknown_lang_falls_back():
    assert tr("Check timeout", "en") == "Check timeout"
    assert tr("Check timeout", "ru") == "Таймаут проверки"
    assert tr("Check timeout", "de") == "Check timeout"
