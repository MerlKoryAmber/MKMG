"""Interface strings: English is the msgid and the default language, Russian is a translation.

The catalog is a standard gettext file, ``gw/web/i18n/ru/LC_MESSAGES/messages.po`` (PLAN.md §4.1,
ADR-0013), read with Babel at start — no compile step. Templates use it through Jinja2's i18n
extension; the CLI and the settings registry through ``tr``. ``tests/test_i18n.py`` extracts every
msgid from code and templates (``pybabel extract`` rules) and checks each has a Russian translation.
"""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

LANGUAGES = ("en", "ru")
PO_FILE = ("web", "i18n", "ru", "LC_MESSAGES", "messages.po")

# msgids used in code outside the settings registry and the templates (the catalog test checks these too).
CODE_MSGIDS = ("changed from default", "stored value is invalid, the default is used", "web not reachable at")


@lru_cache(maxsize=1)
def _load_ru() -> dict[str, str]:
    from babel.messages.pofile import read_po

    path = resources.files("gw").joinpath(*PO_FILE)
    with path.open("rb") as fh:
        catalog = read_po(fh, locale="ru")
    return {m.id: m.string for m in catalog if m.id and isinstance(m.id, str) and m.string}


RU: dict[str, str] = _load_ru()
CATALOGS: dict[str, dict[str, str]] = {"en": {}, "ru": RU}


def N_(msgid: str) -> str:
    """Marks a console text (msgid) carried by an exception or a constant; translated where it is shown."""
    return msgid


def tr(msgid: str, lang: str = "en") -> str:
    """Translate; English (and any missing translation) returns the msgid itself."""
    return CATALOGS.get(lang, {}).get(msgid, msgid)


class Translations:
    """gettext-style object for Jinja2's ``install_gettext_translations``."""

    def __init__(self, lang: str) -> None:
        self.lang = lang

    def gettext(self, message: str) -> str:
        return tr(message, self.lang)

    def ngettext(self, singular: str, plural: str, n: int) -> str:
        return tr(singular if n == 1 else plural, self.lang)

    def pgettext(self, _context: str, message: str) -> str:
        return tr(message, self.lang)

    def npgettext(self, _context: str, singular: str, plural: str, n: int) -> str:
        return self.ngettext(singular, plural, n)
