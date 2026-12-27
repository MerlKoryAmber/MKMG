"""Console accounts, roles and sessions (ADR-0013 п. 4–6).

Roles: ``admin`` (Administrator), ``qmanager`` (Quarantine Manager), ``audit`` (Auditor —
"observer": reads everything, changes nothing), ``helpdesk`` (Auditor + Quarantine Manager — "support").
Portal users (role ``user``) see only the quarantine and lists of their own addresses.

Rights are checked on the server for every request (``web.deps``); the menu only hides what a role
cannot open.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from gw.db.models import Audit, utcnow
from gw.db.models_console import ConsoleUser, WebSession
from gw.db.models_rules import AdOwner
from gw.settings import SettingsService

ROLES = ("admin", "qmanager", "audit", "helpdesk")
ROLE_LABELS = {
    "admin": "Administrator",
    "qmanager": "Quarantine Manager",
    "audit": "Auditor",
    "helpdesk": "Helpdesk",
    "user": "Mailbox owner",
}
VIEW = (
    "dashboard",
    "view_rules",
    "view_config",
    "view_server",
    "view_quarantine",
    "view_tracking",
    "view_queue",
    "view_audit",
    "view_stats",
    "view_userlists",
)
PERMS: dict[str, frozenset[str]] = {
    "admin": frozenset(
        VIEW
        + (
            "edit_rules",
            "edit_config",
            "users",
            "guide",
            "act_server",
            "terminal",
            "act_quarantine",
            "act_queue",
            "edit_userlists",
            "view_virus",  # the virus quarantine: nobody else (owner 25.12.2026)
            "release_virus",
        )
    ),
    "audit": frozenset(VIEW),
    "qmanager": frozenset(
        ("dashboard", "view_quarantine", "act_quarantine", "view_userlists", "edit_userlists")
    ),
    "helpdesk": frozenset(VIEW + ("act_quarantine", "edit_userlists")),
    "user": frozenset(("portal",)),
}
MFA_LOGIN = re.compile(r"[\w.@\\-]{0,128}")  # ivanov, CORP\ivanov, ivanov@corp.example
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SCRYPT = (2**14, 8, 1)  # n, r, p
TOUCH_EVERY = timedelta(seconds=60)


class AuthError(ValueError):
    """Bad input for an account (name, role, password)."""

    def __init__(self, message: str, ui: str | None = None, **params: object) -> None:
        super().__init__(message)
        self.ui = ui
        self.params = params


@dataclass(frozen=True)
class Principal:
    """Who is making the request."""

    kind: str  # console | portal
    name: str
    role: str
    language: str
    csrf: str
    owner_dn: str | None = None

    @property
    def by_link(self) -> bool:
        """Signed in by a link from a letter: one address (``name``), not all of an AD owner (ADR-0035)."""
        return self.kind == "portal" and self.owner_dn is None

    def can(self, perm: str) -> bool:
        return perm in PERMS.get(self.role, frozenset())


# --- passwords ---------------------------------------------------------------------------------------------
def hash_password(password: str) -> str:
    n, r, p = SCRYPT
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        got = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(digest) // 2,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got.hex(), digest)


def check_password_rules(session: Session, password: str) -> None:
    minimum = SettingsService(session).get("web.password_min_length")
    if len(password) < minimum:
        raise AuthError(f"password must be at least {minimum} characters",
                        "The password must be at least {n} characters long", n=minimum)


# --- accounts ----------------------------------------------------------------------------------------------
def add_user(
    session: Session, name: str, role: str, password: str, actor: str, comment: str = ""
) -> ConsoleUser:
    name = name.strip().lower()
    if not NAME_RE.match(name):
        raise AuthError("name: letters, digits, dot, dash and underscore; up to 64 characters",
                        "User name: letters, digits, dot, dash and underscore; up to 64 characters")
    if role not in ROLES:
        raise AuthError(f"role must be one of: {', '.join(ROLES)}", "Choose a role from the list")
    if session.scalars(select(ConsoleUser).where(ConsoleUser.name == name)).first() is not None:
        raise AuthError(f"user {name} already exists", "A user named {name} already exists", name=name)
    check_password_rules(session, password)
    user = ConsoleUser(
        name=name,
        role=role,
        pw_hash=hash_password(password),
        comment=comment[:256],
        created_at=utcnow(),
        enabled=True,
        failed_logins=0,
    )
    session.add(user)
    session.add(Audit(actor=actor, action="user.add", object=name, old_value=None, new_value=role))
    session.commit()
    return user


def shown(user: ConsoleUser) -> str:
    second = f" second_factor {user.mfa_login}".rstrip() if user.second_factor else ""
    return f"{user.role} enabled={user.enabled}{second}"


def update_user(
    session: Session,
    name: str,
    actor: str,
    role: str | None = None,
    enabled: bool | None = None,
    password: str | None = None,
    comment: str | None = None,
    second_factor: bool | None = None,
    mfa_login: str | None = None,
) -> ConsoleUser:
    user = get_user(session, name)
    was_admin = user.role == "admin" and user.enabled
    old, was_comment = shown(user), user.comment or ""
    if role is not None:
        if role not in ROLES:
            raise AuthError(f"role must be one of: {', '.join(ROLES)}", "Choose a role from the list")
        user.role = role
    if enabled is not None:
        user.enabled = enabled
    if comment is not None:
        user.comment = comment[:256]
    if second_factor is not None:
        user.second_factor = second_factor
    if mfa_login is not None:
        if not MFA_LOGIN.fullmatch(mfa_login.strip()):
            raise AuthError("the login in MK 2FA: a login of Active Directory",
                            "Login in MK 2FA: letters, digits, dot, dash, underscore, @ and \\")
        user.mfa_login = mfa_login.strip()
    if password:
        check_password_rules(session, password)
        user.pw_hash = hash_password(password)
        user.failed_logins, user.locked_until = 0, None
    if was_admin and not (user.role == "admin" and user.enabled):
        _last_admin_guard(session, user)
    if role is not None or enabled is False or password:
        # changed rights or password: sessions of this user end
        session.execute(
            delete(WebSession).where(WebSession.kind == "console", WebSession.user_name == user.name)
        )
    new = shown(user) + (" password" if password else "")
    if (user.comment or "") != was_comment:  # at the end: a free text
        old, new = f"{old} comment={was_comment}", f"{new} comment={user.comment or ''}"
    session.add(Audit(actor=actor, action="user.set", object=user.name, old_value=old, new_value=new))
    session.commit()
    return user


def delete_user(session: Session, name: str, actor: str) -> None:
    user = get_user(session, name)
    if user.role == "admin" and user.enabled:
        _last_admin_guard(session, user)
    session.execute(delete(WebSession).where(WebSession.kind == "console", WebSession.user_name == user.name))
    session.add(
        Audit(actor=actor, action="user.delete", object=user.name, old_value=user.role, new_value=None)
    )
    session.delete(user)
    session.commit()


def _last_admin_guard(session: Session, user: ConsoleUser) -> None:
    others = session.scalars(
        select(ConsoleUser).where(
            ConsoleUser.role == "admin", ConsoleUser.enabled.is_(True), ConsoleUser.id != user.id
        )
    ).first()
    if others is None:
        session.rollback()
        raise AuthError("the last enabled administrator cannot be removed, disabled or demoted",
                        "The last enabled administrator cannot be removed, disabled or demoted")


def get_user(session: Session, name: str) -> ConsoleUser:
    user = session.scalars(select(ConsoleUser).where(ConsoleUser.name == name.strip().lower())).first()
    if user is None:
        raise AuthError(f"no such user: {name}", "No user named {name}", name=name)
    return user


# --- sign-in -----------------------------------------------------------------------------------------------
def _aware(t: datetime | None) -> datetime | None:
    return t.replace(tzinfo=UTC) if t is not None and t.tzinfo is None else t


class _Failed:
    """Rows about failed sign-ins in a minute: somebody guessing passwords must not fill the disk, nor hide
    the attempts from other addresses."""

    PER_ADDRESS, ALL = 20, 300

    def __init__(self) -> None:
        self._lock, self._minute, self._count = threading.Lock(), -1, Counter()

    def take(self, address: str) -> str:
        """``row``, ``last`` (it says that more are not listed) or ``none``."""
        minute = int(time.monotonic() // 60)
        with self._lock:
            if minute != self._minute:
                self._minute = minute
                self._count.clear()
            if self._count[address] >= self.PER_ADDRESS or self._count.total() >= self.ALL:
                return "none"  # not counted: only rows written use up the limit for all
            self._count[address] += 1
            n = self._count[address]
        return "row" if n < self.PER_ADDRESS else "last" if n == self.PER_ADDRESS else "none"


FAILED = _Failed()


@lru_cache(maxsize=1)
def _nobody() -> str:
    """A hash to check against when there is no such account: the answer takes the same time."""
    return hash_password(secrets.token_hex(16))


def note_login(session: Session, action: str, name: str | None, client_ip: str = "", reason: str = "",
               actor: str = "") -> None:
    """A sign-in for the audit log, without a commit. ``name`` None: no such account. What was typed is not
    kept then: people type their password into the field of the name."""
    if action.endswith(".failed"):
        row = FAILED.take(client_ip)
        if row == "none":
            return
        reason = "more" if row == "last" else reason
    about = {"client_ip": client_ip, "account": "" if name else "unknown", "reason": reason}
    who = actor or (f"login:{name}" if name else "login")  # an address may be longer than the columns
    session.add(Audit(actor=who[:128], action=action, object=(name or "")[:256], old_value=None,
                      new_value=json.dumps({k: v for k, v in about.items() if v})))


def login_console(
    session: Session, name: str, password: str, now: datetime | None = None, client_ip: str = ""
) -> ConsoleUser | str:
    """The user, or a reason: ``bad`` (unknown name or wrong password — not told apart), ``locked``."""
    now = now or utcnow()
    user = session.scalars(select(ConsoleUser).where(ConsoleUser.name == name.strip().lower())).first()
    if user is None or not user.enabled:
        verify_password(password, _nobody())  # same work as a real check
        note_login(session, "login.failed", user.name if user else None, client_ip,
                   "disabled" if user else "")
        session.commit()
        return "bad"
    locked = _aware(user.locked_until)
    if locked is not None and locked > now:
        note_login(session, "login.failed", user.name, client_ip, "locked")
        session.commit()
        return "locked"
    if not verify_password(password, user.pw_hash):
        _failure(session, user, now, client_ip)
        return "bad"
    if not user.second_factor:  # else the sign-in is not done yet: second_done
        _success(session, user, now, client_ip)
    return user


def _success(session: Session, user: ConsoleUser, now: datetime, client_ip: str) -> None:
    user.failed_logins, user.locked_until, user.last_login_at = 0, None, now
    note_login(session, "login.ok", user.name, client_ip)
    session.commit()


def _failure(session: Session, user: ConsoleUser, now: datetime, client_ip: str, reason: str = "") -> None:
    s = SettingsService(session)
    user.failed_logins = (user.failed_logins or 0) + 1
    note_login(session, "login.failed", user.name, client_ip, reason)
    if user.failed_logins >= s.get("web.login_max_failures"):
        user.locked_until = now + timedelta(minutes=s.get("web.lockout_minutes"))
        user.failed_logins = 0
        session.add(Audit(actor=f"login:{user.name}", action="user.locked", object=user.name, old_value=None,
                          new_value=None))
    session.commit()


# --- the second factor (ADR-0047) --------------------------------------------------------------------------
def stamp(user: ConsoleUser) -> str:
    """Changes with the password, the role and the second factor of the account."""
    text = "\n".join((user.pw_hash, user.role, str(user.second_factor), user.mfa_login))
    return hashlib.sha256(text.encode()).hexdigest()


def second_done(session: Session, name: str, was: str, client_ip: str,
                now: datetime | None = None) -> ConsoleUser | None:
    """MK 2FA has confirmed the person. None: the account is not the one whose password was checked."""
    now = now or utcnow()
    user = session.scalars(select(ConsoleUser).where(ConsoleUser.name == name)).first()
    locked = _aware(user.locked_until) if user is not None else None
    if user is None or not user.enabled or stamp(user) != was or (locked is not None and locked > now):
        return None
    _success(session, user, now, client_ip)
    return user


def second_failed(session: Session, name: str, client_ip: str, now: datetime | None = None) -> bool:
    """Not confirmed, or a wrong code: counts as a wrong password. True: the account is locked now."""
    now = now or utcnow()
    user = session.scalars(select(ConsoleUser).where(ConsoleUser.name == name)).first()
    if user is not None:
        _failure(session, user, now, client_ip, "second_factor")
    until = _aware(user.locked_until) if user is not None else None
    return until is not None and until > now


def login_dev(session: Session, name: str, now: datetime | None = None) -> ConsoleUser | None:
    """Lab mode without a password: an enabled account by name; every such sign-in is audited."""
    user = session.scalars(select(ConsoleUser).where(ConsoleUser.name == name.strip().lower())).first()
    if user is None or not user.enabled:
        return None
    user.last_login_at = now or utcnow()
    session.add(Audit(actor=f"login:{user.name}", action="login.dev", object=user.name, old_value=None,
                      new_value=None))
    session.commit()
    return user


def portal_owner(session: Session, login: str) -> AdOwner | None:
    """The downloaded AD object a portal login names (sAMAccountName or UPN); only known owners sign in."""
    ident = login.strip().lower()
    if not ident:
        return None
    return session.scalars(select(AdOwner).where((AdOwner.sam == ident) | (AdOwner.upn == ident))).first()


# --- sessions ----------------------------------------------------------------------------------------------
def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii", "ignore")).hexdigest()


def new_session(
    session: Session, kind: str, user_name: str, role: str, language: str, owner_dn: str | None = None
) -> str:
    token = secrets.token_urlsafe(32)
    now = utcnow()
    purge_sessions(session, now)
    session.add(
        WebSession(
            token_hash=_digest(token),
            kind=kind,
            user_name=user_name,
            role=role,
            owner_dn=owner_dn,
            csrf=secrets.token_urlsafe(24),
            language=language,
            created_at=now,
            last_seen_at=now,
        )
    )
    session.commit()
    return token


def session_key(token: str | None) -> str:
    """A name of the session for the server's own tables (never the token itself)."""
    return _digest(token or "")


def _still_ours(session: Session, address: str) -> bool:
    from gw.quarantine import links

    return links.ours(session, SettingsService(session), address)


def _limits(session: Session) -> tuple[timedelta, timedelta]:
    """How long a session lives without activity, and at all."""
    s = SettingsService(session)
    return (timedelta(minutes=s.get("web.session_idle_minutes")),
            timedelta(hours=s.get("web.session_max_hours")))


def find_session(session: Session, token: str | None, now: datetime | None = None,
                 touch: bool = True) -> Principal | None:
    if not token:
        return None
    now = now or utcnow()
    row = session.get(WebSession, _digest(token))
    if row is None:
        return None
    idle, longest = _limits(session)
    seen = _aware(row.last_seen_at)
    if seen + idle < now or _aware(row.created_at) + longest < now:
        session.delete(row)
        session.commit()
        return None
    if row.kind == "console":
        user = session.scalars(select(ConsoleUser).where(ConsoleUser.name == row.user_name)).first()
        if user is None or not user.enabled or user.role != row.role:
            session.delete(row)
            session.commit()
            return None
    elif SettingsService(session).get("web.portal" if row.owner_dn else "quarantine.link_login") != "on":
        session.delete(row)  # this way of signing in was turned off
        session.commit()
        return None
    elif not row.owner_dn and not _still_ours(session, row.user_name):
        session.delete(row)  # signed in by a link, and the mailbox is gone since
        session.commit()
        return None
    if touch and now - seen > TOUCH_EVERY:
        row.last_seen_at = now
        session.commit()
    return Principal(row.kind, row.user_name, row.role, row.language, row.csrf, row.owner_dn)


def set_language(session: Session, token: str, language: str) -> None:
    row = session.get(WebSession, _digest(token))
    if row is None:
        return
    row.language = language
    if row.kind == "console":
        user = session.scalars(select(ConsoleUser).where(ConsoleUser.name == row.user_name)).first()
        if user is not None:
            user.language = language
    session.commit()


def end_session(session: Session, token: str | None) -> None:
    if token:
        session.execute(delete(WebSession).where(WebSession.token_hash == _digest(token)))
        session.commit()


def purge_sessions(session: Session, now: datetime | None = None) -> int:
    now = now or utcnow()
    idle, longest = _limits(session)
    over = or_(WebSession.last_seen_at < now - idle, WebSession.created_at < now - longest)
    gone = delete(WebSession).where(over).execution_options(synchronize_session=False)
    n = session.execute(gone).rowcount or 0
    session.commit()
    return n
