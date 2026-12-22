"""KAM rules and rule updates of SpamAssassin (ADR-0022). Every key is described in docs/guide/kam.md."""

from __future__ import annotations

from gw.settings import validators as v
from gw.settings.registry import SettingDef

KAM_DEFS = [
    SettingDef(
        key="kam.mode",
        label="KAM rules",
        hint="An extra rule set for SpamAssassin, made for a spam threshold of 5 and above. Off: not used. "
        "Shadow: its score is counted, shown in the message card and compared below, mail is handled as "
        "before. On: the score is added to the spam score of inbound mail, and rules may use the What object "
        "\"KAM score at least\" for both directions.",
        type=str, default="off", choices=("off", "shadow", "on"),
    ),
    SettingDef(
        key="kam.timeout_seconds",
        label="Wait for KAM at most",
        hint="No answer in this time: the message goes on without the KAM score, it is never held.",
        type=int, default=20, min=2, max=120, unit="seconds",
    ),
    SettingDef(
        key="spamrules.auto_update",
        label="Update spam rules automatically",
        hint="Once a day: the SpamAssassin rules and, unless KAM is off, the KAM rules. Every update is "
        "checked by signature and tried before use; one that does not work is put back. Off: only by the "
        "button below.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="kam.scores",
        label="Own scores of KAM rules",
        hint="Your score instead of the one of the KAM set, only for the KAM check; kept over updates. "
        "Edited on the KAM Scores tab.",
        type=str, default="", validate=v.sa_scores,
    ),
]
