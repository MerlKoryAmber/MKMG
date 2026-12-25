"""The database part of a backup (ADR-0038): rules, objects, personal lists, settings, console accounts.

Runs as the service user. A restore is one transaction: an error leaves everything as it was. The preview is
the same restore taken back, so it shows exactly what would happen.
"""

from __future__ import annotations

import json
import re
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from gw.backup import DAMAGED, BackupError
from gw.db.models import Audit, utcnow
from gw.db.models_console import ConsoleUser, UserList, WebSession
from gw.i18n import N_
from gw.rules import store, userlists
from gw.settings import REGISTRY, SettingsService
from gw.web.auth import MFA_LOGIN, NAME_RE, ROLES, shown

PARTS = ("rules", "config")
# What belongs to this server and not to the configuration: never restored. The series of links is here
# because an old number would bring revoked links back to life (ADR-0035).
KEPT = frozenset({"mail.port_in", "mail.port_out", "learn.port", "learn.ham_port", "backup.dir", "model.path",
                  "quarantine.link_series"})
NO_ADMIN = N_("The backup has no enabled administrator account.")
HASH = re.compile(r"scrypt\$\d{1,7}\$\d{1,2}\$\d{1,2}\$[0-9a-f]{16,128}\$[0-9a-f]{32,128}")
SHOWN = 200  # characters of a value in the preview


def export(session: Session) -> dict[str, Any]:
    svc = SettingsService(session)
    return {
        "rules": store.export_rules(session),
        "lists": [[r.owner, r.kind, r.pattern] for r in session.scalars(
            select(UserList).order_by(UserList.owner, UserList.kind, UserList.pattern))],
        "settings": {k: svc.get(k) for k in REGISTRY if k not in KEPT},
        "users": [{k: getattr(u, k) for k in ("name", "role", "pw_hash", "language", "enabled", "comment",
                                                "second_factor", "mfa_login")}
                  for u in session.scalars(select(ConsoleUser).order_by(ConsoleUser.name))],
    }


def restore(session: Session, db: dict[str, Any], parts: list[str], actor: str, name: str = "",
            write: bool = True) -> dict[str, Any]:
    """Replace the chosen parts; returns what changed. ``write=False``: only try it."""
    out: dict[str, Any] = {}
    try:
        try:
            if "config" in parts:  # first: rules are checked against the settings
                out |= _settings(session, dict(db["settings"]), actor)
                out |= _users(session, list(db["users"]), actor)
            if "rules" in parts:
                done = store.import_rules(session, str(db["rules"]), actor, apply=True, commit=False)
                out |= {k: len(getattr(done, k)) for k in done.__dataclass_fields__}
                out |= _lists(session, list(db["lists"]), actor)
        except (KeyError, TypeError, AttributeError) as exc:
            raise BackupError(DAMAGED) from exc
        session.add(Audit(actor=actor, action="backup.restore", object=name, old_value=None,
                          new_value=json.dumps({k: len(v) if isinstance(v, list) else v
                                                for k, v in out.items() if v}, sort_keys=True)))
        session.flush()
        if write:
            session.commit()
        else:
            session.rollback()
        return out
    except BaseException:
        session.rollback()
        raise


def _settings(session: Session, values: dict[str, Any], actor: str) -> dict[str, Any]:
    """A setting the backup does not know (it came with a later release) stays as it is."""
    svc = SettingsService(session)
    ours = {k: v for k, v in values.items() if k in REGISTRY and k not in KEPT}
    before = {k: svc.get(k) for k in ours}
    errors = svc.set_many(ours, actor, commit=False)
    if errors:
        key, exc = next(iter(errors.items()))
        exc.setting = key  # the console names it
        raise exc
    session.flush()

    def shown(v: Any) -> Any:
        return v if not isinstance(v, str) or len(v) <= SHOWN else None

    return {"settings": [[k, shown(before[k]), shown(svc.get(k))] for k in ours if svc.get(k) != before[k]]}


def _like(old: ConsoleUser | None) -> dict[str, Any]:
    """The second factor of an account, for a backup that says nothing of it."""
    return {"second_factor": bool(old and old.second_factor), "mfa_login": old.mfa_login if old else ""}


def _users(session: Session, users: list[dict[str, Any]], actor: str) -> dict[str, Any]:
    """The accounts of the backup take the place of ours; the one who restores keeps theirs as it is."""
    me = actor.removeprefix("web:") if actor.startswith("web:") else None
    new = {}
    for u in users:
        name, role, pw, lang = str(u["name"]), u["role"], str(u["pw_hash"]), u.get("language")
        if not NAME_RE.match(name) or role not in ROLES or not HASH.fullmatch(pw) or name in new:
            raise BackupError(DAMAGED)
        new[name] = {"role": role, "pw_hash": pw, "enabled": bool(u["enabled"]),
                     "language": str(lang)[:8] if lang else None,
                     "comment": str(u.get("comment") or "")[:256]}
        if "second_factor" in u:  # a backup made before it leaves the accounts here as they are
            login = str(u.get("mfa_login") or "")
            if not MFA_LOGIN.fullmatch(login):
                raise BackupError(DAMAGED)
            new[name] |= {"second_factor": bool(u["second_factor"]), "mfa_login": login}
    have = {u.name: u for u in session.scalars(select(ConsoleUser))}
    new.pop(me, None)
    counts = {"users_added": 0, "users_changed": 0, "users_removed": 0}
    signed_out = []

    def audit(action: str, name: str, old: ConsoleUser | None, now: dict[str, Any] | None) -> None:
        session.add(Audit(actor=actor, action=action, object=name,
                          old_value=shown(old) if old else None,
                          new_value=shown(ConsoleUser(**(_like(old) | now))) if now else None))

    for name in sorted(set(have) - set(new) - {me}):
        audit("user.delete", name, have[name], None)
        session.delete(have[name])
        signed_out.append(name)
        counts["users_removed"] += 1
    for name, want in new.items():
        row = have.get(name)
        if row is None:
            audit("user.add", name, None, want)
            session.add(ConsoleUser(name=name, created_at=utcnow(), failed_logins=0, **want))
            counts["users_added"] += 1
        elif any(getattr(row, k) != v for k, v in want.items()):
            audit("user.set", name, row, want)
            if row.pw_hash != want["pw_hash"] or (want.get("second_factor") and not row.second_factor):
                signed_out.append(name)
            for k, v in want.items():
                setattr(row, k, v)
            counts["users_changed"] += 1
    if signed_out:
        session.execute(delete(WebSession).where(WebSession.kind == "console",
                                                 WebSession.user_name.in_(signed_out)))
    session.flush()
    if session.scalars(select(ConsoleUser.id).where(ConsoleUser.role == "admin",
                                                    ConsoleUser.enabled.is_(True))).first() is None:
        raise BackupError(NO_ADMIN)
    return counts


def _lists(session: Session, entries: list[list[str]], actor: str) -> dict[str, Any]:
    want = set()
    for owner, kind, pattern in entries:
        if kind not in ("welcome", "block") or not 0 < len(str(owner)) <= 1024:
            raise BackupError(DAMAGED)
        try:
            want.add((str(owner), kind, userlists.normalise(str(pattern))))
        except ValueError as exc:
            raise BackupError(DAMAGED) from exc
    have = {(r.owner, r.kind, r.pattern): r for r in session.scalars(select(UserList))}
    for key in set(have) - want:
        session.delete(have[key])
    for owner, kind, pattern in sorted(want - set(have)):
        session.add(UserList(owner=owner, kind=kind, pattern=pattern, created_by=actor[:320],
                             created_at=utcnow()))
    session.flush()
    return {"lists_added": len(want - set(have)), "lists_removed": len(set(have) - want)}
