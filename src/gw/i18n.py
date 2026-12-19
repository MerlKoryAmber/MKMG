"""Interface strings: English is the msgid and the default language, Russian is a translation.

Stage 1a keeps the catalog in code so the CLI and tests can use it; the console (stage 5) moves it
to gettext/Babel catalogs with the same msgids (PLAN.md §4.1, ADR-0008).
"""

from __future__ import annotations

LANGUAGES = ("en", "ru")

RU: dict[str, str] = {
    # settings: labels
    "AD lookup cache lifetime": "Срок кэша проверки в AD",
    "Check timeout": "Таймаут проверки",
    "Quarantine retention": "Срок хранения в карантине",
    "Spam score: low": "Спам-счёт: низкий",
    "Spam score: medium": "Спам-счёт: средний",
    "Spam score: high": "Спам-счёт: высокий",
    "Default interface language": "Язык интерфейса по умолчанию",
    # settings: hints
    "How long a recipient check result from Active Directory is reused before asking AD again.":
        "Сколько времени повторно используется ответ AD о получателе, прежде чем спросить AD снова.",
    "Maximum time for one check (spam, antivirus, DNS). A check that does not finish in time "
    "defers the message; it is never lost.":
        "Предел времени одной проверки (спам, антивирус, DNS). Не успела — письмо откладывается, "
        "но не теряется.",
    "How long a quarantined message is kept before it is deleted.":
        "Сколько хранится письмо в карантине до удаления.",
    "Inbound messages with a SpamAssassin score at or above this go to the spam quarantine.":
        "Входящие письма со счётом SpamAssassin не ниже этого идут в карантин спама.",
    "Inbound messages with a score at or above this go to the spam quarantine.":
        "Входящие письма со счётом не ниже этого идут в карантин спама.",
    "Inbound messages with a score at or above this are rejected.":
        "Входящим письмам со счётом не ниже этого — отказ.",
    "Language of the console for users who have not chosen one.":
        "Язык консоли для пользователей, которые его не выбрали.",
    # CLI (stage 1a operator interface). Error messages stay English (operational logs).
    "changed from default": "изменено относительно значения по умолчанию",
    "web not reachable at": "веб-служба недоступна по адресу",
    "stored value is invalid, the default is used":
        "сохранённое значение недопустимо, действует значение по умолчанию",
    # units
    "seconds": "секунды",
    "days": "дни",
    "points": "баллы",
}

CATALOGS: dict[str, dict[str, str]] = {"en": {}, "ru": RU}

# msgids used in code outside the settings registry (the catalog test checks these too).
CODE_MSGIDS = ("changed from default", "stored value is invalid, the default is used", "web not reachable at")


def tr(msgid: str, lang: str = "en") -> str:
    """Translate; English (and any missing translation) returns the msgid itself."""
    return CATALOGS.get(lang, {}).get(msgid, msgid)
