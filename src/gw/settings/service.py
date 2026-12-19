from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from gw.db.models import Audit, Setting, utcnow
from gw.settings.registry import REGISTRY, SettingDef, get_def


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

    def is_default(self, key: str) -> bool:
        get_def(key)
        return self.session.get(Setting, key) is None

    def set(self, key: str, raw: Any, actor: str) -> Any:
        definition: SettingDef = get_def(key)
        value = definition.coerce(raw)
        row = self.session.get(Setting, key)
        old = row.value if row is not None else None
        new = json.dumps(value)
        if row is None:
            self.session.add(Setting(key=key, value=new, updated_by=actor, updated_at=utcnow()))
        else:
            row.value = new
            row.updated_by = actor
            row.updated_at = utcnow()
        self.session.add(Audit(actor=actor, action="setting.set", object=key, old_value=old, new_value=new))
        self.session.commit()
        return value

    def all(self) -> dict[str, Any]:
        return {key: self.get(key) for key in REGISTRY}
