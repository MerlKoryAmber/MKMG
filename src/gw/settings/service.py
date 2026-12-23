from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from gw.db.models import Audit, Setting, utcnow
from gw.settings.registry import REGISTRY, SettingDef, SettingError, get_def

# Settings that must keep an order among themselves: (key, key, ...) ascending.
ORDERED_GROUPS: tuple[tuple[str, ...], ...] = (
    ("spam.threshold_low", "spam.threshold_mid", "spam.threshold_high"),
    ("dnsbl.mark_threshold", "dnsbl.threshold"),  # ADR-0020: the lower threshold is not above the refusal
)
# Ports of one server: no two of them may be the same.
DISTINCT = ("mail.port_in", "mail.port_out", "learn.port", "learn.ham_port")


def _same_port(values: dict[str, Any], get) -> dict[str, SettingError]:
    """Errors for the changed ports that another port setting already has."""
    merged = {k: values[k] if k in values else get(k) for k in DISTINCT}
    return {k: SettingError(f"{k}: port {values[k]} is already used by another setting",
                            "This port is already chosen for another purpose")
            for k in DISTINCT if k in values and any(o != k and v == values[k] for o, v in merged.items())}


class SettingsService:
    """Read and change settings. Every change is written to ``audit`` (old → new, who)."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get(self, key: str) -> Any:
        definition = get_def(key)
        row = self.session.get(Setting, key)
        if row is None:
            return definition.default
        try:
            return definition.coerce(json.loads(row.value))
        except (ValueError, TypeError):
            # A stored value that no longer fits the definition must not break mail handling:
            # fall back to the default; the console shows the stored value as invalid.
            return definition.default

    def stored_invalid(self, key: str) -> bool:
        """True when a row exists but its value no longer fits the definition (``get`` uses the default)."""
        definition = get_def(key)
        row = self.session.get(Setting, key)
        if row is None:
            return False
        try:
            definition.coerce(json.loads(row.value))
            return False
        except (ValueError, TypeError):
            return True

    def is_default(self, key: str) -> bool:
        """True when the value in effect equals the default (a stored default counts as default)."""
        d = get_def(key)
        return self.session.get(Setting, key) is None or self.get(key) == d.coerce(d.default)

    def set(self, key: str, raw: Any, actor: str) -> Any:
        definition: SettingDef = get_def(key)
        value = definition.coerce(raw)
        self._check_order(key, value)
        if key in DISTINCT and value != self.get(key):
            for error in _same_port({key: value}, self.get).values():
                raise error
        row = self.session.get(Setting, key)
        old = row.value if row is not None else None
        new = json.dumps(value)
        if old == new:  # nothing changed: no "on" → "on" in the audit log
            return value
        if row is None:
            self.session.add(Setting(key=key, value=new, updated_by=actor, updated_at=utcnow()))
        else:
            row.value = new
            row.updated_by = actor
            row.updated_at = utcnow()
        self.session.add(Audit(actor=actor, action="setting.set", object=key, old_value=old, new_value=new))
        self.session.commit()
        return value

    def set_many(self, raw: dict[str, Any], actor: str, commit: bool = True) -> dict[str, SettingError]:
        """Change several settings at once (a console form): all are checked first, then all are written in
        one transaction. Returns {key: error}; nothing is written when there is any error."""
        errors: dict[str, SettingError] = {}
        values: dict[str, Any] = {}
        for key, value in raw.items():
            try:
                values[key] = get_def(key).coerce(value)
            except SettingError as exc:
                errors[key] = exc
        if errors:
            return errors
        errors.update(_same_port({k: v for k, v in values.items() if k in DISTINCT and v != self.get(k)},
                                 lambda k: values.get(k, self.get(k))))
        for group in ORDERED_GROUPS:
            merged = [values.get(k, self.get(k)) for k in group]
            if any(a > b for a, b in zip(merged, merged[1:], strict=False)):
                for k in group:
                    if k in values:
                        errors[k] = SettingError(f"{k}: must keep the order {' <= '.join(group)}",
                                                 "Keep the order: {order}", order=group)
        if errors:
            return errors
        for key, value in values.items():
            if value == self.get(key) and not self.stored_invalid(key):
                continue
            row = self.session.get(Setting, key)
            old = row.value if row is not None else None
            new = json.dumps(value)
            if row is None:
                self.session.add(Setting(key=key, value=new, updated_by=actor, updated_at=utcnow()))
            else:
                row.value, row.updated_by, row.updated_at = new, actor, utcnow()
            self.session.add(Audit(actor=actor, action="setting.set", object=key, old_value=old,
                                   new_value=new))
        if commit:
            self.session.commit()
        return {}

    def _check_order(self, key: str, value: Any) -> None:
        for group in ORDERED_GROUPS:
            if key not in group:
                continue
            values = [value if k == key else self.get(k) for k in group]
            if any(a > b for a, b in zip(values, values[1:], strict=False)):
                shown = ", ".join(f"{k}={v}" for k, v in zip(group, values, strict=True))
                raise SettingError(f"{key}: must keep the order {' <= '.join(group)}: {shown}")

    def all(self) -> dict[str, Any]:
        return {key: self.get(key) for key in REGISTRY}
