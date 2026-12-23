"""Hardening settings (stage 8, ADR-0016): MIME limits, the filter watchdog, backups, queue alerts."""

from __future__ import annotations

from gw.settings.model_defs import _abs_path
from gw.settings.registry import SettingDef

HARDENING_DEFS = [
    SettingDef(
        key="mime.max_parts",
        label="Most MIME parts in a message",
        hint="A message with more parts is treated as broken MIME and held in quarantine: "
        "such a message is built to overload the scanners.",
        type=int,
        default=500,
        unit="parts",
        min=10,
        max=100000,
    ),
    SettingDef(
        key="mime.max_depth",
        label="Deepest MIME nesting",
        hint="A message nested deeper is treated as broken MIME and held in quarantine.",
        type=int,
        default=20,
        unit="levels",
        min=3,
        max=100,
    ),
    SettingDef(
        key="filter.time_limit_seconds",
        label="Time limit for checking one message",
        hint="A check that runs longer is stopped; the message stays in the Postfix queue and is tried again "
        "later (never lost). Postfix itself stops the filter three minutes after this limit.",
        type=int,
        default=300,
        unit="seconds",
        min=60,
        max=3600,
    ),
    SettingDef(
        key="filter.processes",
        label="Messages checked at the same time",
        hint="Parallel filter processes per direction. More means higher throughput and more "
        "memory (SpamAssassin and ClamAV take the most). Applied to Postfix with the next apply.",
        type=int,
        default=4,
        unit="processes",
        min=1,
        max=50,
    ),
    SettingDef(
        key="backup.schedule",
        label="Daily backup",
        hint="Make a backup of the settings and rules every day.",
        type=str,
        default="on",
        choices=("on", "off"),
    ),
    SettingDef(
        key="backup.hour",
        label="Hour of the daily backup",
        hint="0 to 23, in the time zone for rules. A missed one is made as soon as the server runs again.",
        type=int,
        default=3,
        min=0,
        max=23,
    ),
    SettingDef(
        key="backup.dir",
        label="Backup folder",
        hint="Where backups are written. Readable by root only, they hold keys. Better on another disk or a "
        "mounted share.",
        type=str,
        default="/var/backups/mkmg",
        validate=_abs_path,
    ),
    SettingDef(
        key="backup.keep_days",
        label="Keep backups for",
        hint="Older backups, also those made by hand, are deleted after the next scheduled one.",
        type=int,
        default=14,
        unit="days",
        min=1,
        max=365,
    ),
    SettingDef(
        key="queue.alert_deferred",
        label="Warn when deferred messages exceed",
        hint="The dashboard and the metrics show a warning when the Postfix queue holds more deferred "
        "messages than this. 0: no warning.",
        type=int,
        default=100,
        unit="messages",
        min=0,
        max=1000000,
    ),
]
