"""Console settings (stage 5, ADR-0013): sign-in and sessions."""

from __future__ import annotations

from gw.settings.registry import SettingDef

CONSOLE_DEFS = [
    SettingDef(
        key="api.requests_per_minute",
        label="Requests a minute for one key",
        hint="More requests than this are refused with the code 429 until the minute is over.",
        type=int, default=120, min=1, max=6000,
    ),
    SettingDef(
        key="terminal.enabled",
        label="Server console",
        hint="Button \"Console\" in Administration: a terminal of the server in its own window. Only for "
             "administrators; the server asks for the name and password of its own account.",
        type=str, default="off", choices=("off", "on"),
    ),
    SettingDef(
        key="terminal.idle_minutes",
        label="Server console idle timeout",
        hint="The window is closed when nothing was typed for this long.",
        type=int, default=15, unit="minutes", min=1, max=240,
    ),
    SettingDef(
        key="web.session_idle_minutes",
        label="Session idle timeout",
        hint="A console or quarantine portal session without activity for this long is signed out.",
        type=int, default=60, unit="minutes", min=5, max=1440,
    ),
    SettingDef(
        key="web.session_max_hours",
        label="Longest session",
        hint="A console or quarantine portal session ends after this long even while it is used: "
             "sign in again. An open server console window is closed too.",
        type=int, default=12, unit="hours", min=1, max=720,
    ),
    SettingDef(
        key="web.login_max_failures",
        label="Failed sign-ins before lock",
        hint="After this many wrong passwords in a row the account is locked for the lock time.",
        type=int, default=5, min=3, max=20,
    ),
    SettingDef(
        key="web.lockout_minutes",
        label="Lock time",
        hint="How long an account stays locked after too many wrong passwords.",
        type=int, default=15, unit="minutes", min=1, max=1440,
    ),
    SettingDef(
        key="web.password_min_length",
        label="Minimum password length",
        hint="Shortest password allowed for console accounts.",
        type=int, default=12, min=8, max=128,
    ),
    SettingDef(
        key="web.portal",
        label="Sign in with an Active Directory password",
        hint="Let mailbox owners sign in with their Active Directory account to see the quarantine of all "
             "their addresses and their personal welcome and block lists.",
        type=str, default="on", choices=("off", "on"),
    ),
]
