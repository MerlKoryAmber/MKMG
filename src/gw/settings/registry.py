"""Settings registry: every tunable value is declared here once (PLAN.md §1.2 п. 7).

Each definition carries a human label and hint as English msgids (translated via ``gw.i18n``),
the value type, unit, allowed range or choices, and the default. The value itself lives in the
``settings`` table; when there is no row, the default applies.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


class SettingError(ValueError):
    """Invalid setting value. ``str()`` is for the CLI and logs; ``ui``/``params`` — the console text
    (msgid)."""

    def __init__(self, message: str, ui: str = "Invalid value", **params: object) -> None:
        super().__init__(message)
        self.ui = ui
        self.params = params


@dataclass(frozen=True)
class SettingDef:
    key: str
    label: str  # English msgid
    hint: str  # English msgid
    type: type  # int | float | str
    default: Any
    unit: str | None = None  # English msgid, e.g. "seconds"
    min: float | None = None
    max: float | None = None
    choices: tuple[str, ...] = field(default=())
    # Extra check for structured strings (domains, networks, next hops); returns an error text or None.
    validate: Callable[[Any], str | None] | None = None
    multiline: bool = False

    def coerce(self, raw: Any) -> Any:
        """Parse and validate a value; raise SettingError with a clear reason."""
        try:
            if self.type is int:
                if isinstance(raw, bool) or (isinstance(raw, float) and not raw.is_integer()):
                    raise ValueError
                value: Any = int(raw)
            elif self.type is float:
                value = float(raw)
            else:
                value = str(raw)
        except (TypeError, ValueError) as exc:
            message = f"{self.key}: expected {self.type.__name__}, got {raw!r}"
            if self.type in (int, float):
                raise SettingError(message, "Enter a number") from exc
            raise SettingError(message, "Invalid value") from exc
        if self.multiline and isinstance(value, str):
            value = value.replace("\r\n", "\n").replace("\r", "\n")
        if isinstance(value, str) and any(c in value for c in ("\x00" if self.multiline else "\r\n\x00")):
            raise SettingError(f"{self.key}: line breaks are not allowed", "Line breaks are not allowed")
        if self.choices and value not in self.choices:
            raise SettingError(f"{self.key}: {value!r} is not one of {', '.join(self.choices)}",
                               "Choose one of the offered values")
        if self.min is not None and value < self.min:
            raise SettingError(f"{self.key}: {value} is below the minimum {self.min:g}", "At least {min}",
                               min=f"{self.min:g}")
        if self.max is not None and value > self.max:
            raise SettingError(f"{self.key}: {value} is above the maximum {self.max:g}", "At most {max}",
                               max=f"{self.max:g}")
        if self.validate is not None:
            if isinstance(value, str):
                value = value.strip()
            problem = self.validate(value)
            if problem:
                raise SettingError(f"{self.key}: {problem}",
                                   "Invalid value: check the format described under the field")
        return value


# Mail path settings (stage 1b) live in their own module to keep this one short.
from gw.settings.access_defs import ACCESS_DEFS  # noqa: E402
from gw.settings.check_defs import CHECK_DEFS  # noqa: E402
from gw.settings.console_defs import CONSOLE_DEFS  # noqa: E402
from gw.settings.hardening_defs import HARDENING_DEFS  # noqa: E402
from gw.settings.kam_defs import KAM_DEFS  # noqa: E402
from gw.settings.letter_defs import LETTER_DEFS  # noqa: E402
from gw.settings.mail_defs import MAIL_DEFS  # noqa: E402
from gw.settings.model_defs import MODEL_DEFS  # noqa: E402
from gw.settings.outbound_defs import OUTBOUND_DEFS  # noqa: E402
from gw.settings.rule_defs import RULE_DEFS  # noqa: E402
from gw.settings.syslog_defs import SYSLOG_DEFS  # noqa: E402

_DEFS = [
    SettingDef(
        key="check.timeout_seconds",
        label="Check timeout",
        hint="Maximum time for one check (spam, antivirus, DNS). A check that does not finish in time "
             "defers the message; it is never lost.",
        type=int, default=60, unit="seconds", min=5, max=600,
    ),
    SettingDef(
        key="quarantine.retention_days",
        label="Quarantine retention",
        hint="How long a message in the quarantine is kept before it is deleted.",
        type=int, default=7, unit="days", min=1, max=365,
    ),
    SettingDef(
        key="spam.threshold_low",
        label="Spam score: low",
        hint="Messages with a SpamAssassin score at or above this: inbound go to the quarantine, "
             "outbound are blocked (starter rules).",
        type=float, default=3.0, unit="points", min=0, max=100,
    ),
    SettingDef(
        key="spam.threshold_mid",
        label="Spam score: medium",
        hint="Inbound messages with a score at or above this go to the quarantine (starter rules).",
        type=float, default=5.0, unit="points", min=0, max=100,
    ),
    SettingDef(
        key="spam.threshold_high",
        label="Spam score: high",
        hint="Inbound messages with a score at or above this are blocked (starter rules).",
        type=float, default=10.0, unit="points", min=0, max=100,
    ),
    SettingDef(
        key="ui.default_language",
        label="Default interface language",
        hint="Language of the console for users who have not chosen one.",
        type=str, default="en", choices=("en", "ru"),
    ),
    SettingDef(
        key="ui.default_theme",
        label="Default theme",
        hint="Colour theme of the console for users who have not chosen one in their menu (as in MK 2FA).",
        type=str, default="standard",
        choices=("standard", "forest", "steampunk", "itheme", "aurora", "lake", "xmas"),
    ),
] + MAIL_DEFS + CHECK_DEFS + RULE_DEFS + CONSOLE_DEFS + OUTBOUND_DEFS + MODEL_DEFS + HARDENING_DEFS \
    + KAM_DEFS + LETTER_DEFS + SYSLOG_DEFS + ACCESS_DEFS

REGISTRY: dict[str, SettingDef] = {d.key: d for d in _DEFS}


def get_def(key: str) -> SettingDef:
    try:
        return REGISTRY[key]
    except KeyError as exc:
        raise SettingError(f"unknown setting: {key}") from exc
