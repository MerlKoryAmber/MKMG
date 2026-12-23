"""Rule and quarantine settings (stages 3–4, ADR-0012). The rules themselves are in the ``rules`` table."""

from __future__ import annotations

from gw.settings import validators as v
from gw.settings.registry import SettingDef

RULE_DEFS = [
    SettingDef(
        key="rules.ndr_on_block",
        label="Notify sender on block",
        hint="When a rule blocks a message, send the sender a non-delivery report. Off by default: spam senders are usually forged, and reports to them land on innocent people.",
        type=str, default="off", choices=("off", "on"),
    ),
    SettingDef(
        key="rules.dangerous_extensions",
        label="Dangerous file extensions",
        hint="Attachments with these extensions match the \"dangerous attachment\" condition of rules "
             "(one per row, without the dot).",
        type=str, default="exe,com,scr,pif,bat,cmd,vbs,vbe,js,jse,wsf,wsh,hta,cpl,msi,msp,ps1,lnk,jar,reg",
        validate=v.extension_list,
    ),
    SettingDef(
        key="rules.timezone",
        label="Time zone for rules",
        hint="Time zone in which the \"when\" conditions of rules (days, hours) are evaluated.",
        type=str, default="Europe/Moscow", validate=v.timezone_name,
    ),
    SettingDef(
        key="quarantine.virus_retention_days",
        label="Virus quarantine retention",
        hint="How long a message in the virus quarantine is kept before it is deleted.",
        type=int, default=7, unit="days", min=1, max=365,
    ),
    SettingDef(
        key="quarantine.daily_report",
        label="Daily quarantine report",
        hint="Once a day, send each recipient with new messages in the spam quarantine a list of them.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="quarantine.public_url",
        label="Quarantine link address",
        hint="Address of this console as the computers of users see it (https://host:port, without the "
             "port it is 443). Empty: letters have no links.",
        type=str, default="", validate=v.https_url_or_empty,
    ),
    SettingDef(
        key="quarantine.link_login",
        label="Sign in by a link from the letter",
        hint="Links in the letters open the quarantine of that address without a password for as long as "
             "messages are kept. Whoever has the letter can use them. Off: letters lead to the sign-in page.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="quarantine.link_request",
        label="Send a link on request",
        hint="The sign-in page of the quarantine offers to send a link to an address, at most once an hour. "
             "Works together with the sign-in by a link.",
        type=str, default="off", choices=("off", "on"),
    ),
    SettingDef(
        key="quarantine.view_images",
        label="Pictures of other servers in a message",
        hint="A message in the quarantine opens without them. \"On\" adds the button \"Load pictures\": the "
             "sender then learns that the message was opened.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="quarantine.preview_users",
        label="Attachments shown to users",
        hint="The owner of a mailbox opens pictures, PDF, text, Word and Excel files right in the "
             "quarantine: as a picture or as text, never the file itself. Administrators always can.",
        type=str, default="off", choices=("off", "on"),
    ),
    SettingDef(
        key="quarantine.preview_max_mb",
        label="Largest attachment shown",
        hint="A larger file is not opened in the quarantine.",
        type=int, default=20, unit="MB", min=1, max=100,
    ),
    SettingDef(
        key="quarantine.link_series",
        label="Links from the letters revoked",
        hint="Changes when an administrator revokes the links given out before.",
        type=str, default="", validate=v.hex_or_empty,
    ),
    SettingDef(
        key="quarantine.report_from",
        label="Report sender",
        hint="Address the daily report and notices come from. Empty: postmaster at the gateway's host name.",
        type=str, default="", validate=v.email_or_empty,
    ),
    SettingDef(
        key="notify.language",
        label="Language of messages to users",
        hint="Language of the daily report, removed-attachment notices and non-delivery reports.",
        type=str, default="en", choices=("en", "ru"),
    ),
]
