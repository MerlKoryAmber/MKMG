"""Check settings (stage 2): antivirus, spam, SPF. Decisions on the verdicts are rules (stage 3)."""

from __future__ import annotations

from gw.settings import validators as v
from gw.settings.registry import SettingDef

CHECK_DEFS = [
    SettingDef(
        key="checks.antivirus",
        label="Antivirus check",
        hint="Scan every message with ClamAV. What happens to a message with a virus is decided by the "
             "rules (starter set: virus quarantine). Content above the scanner's size limits is marked "
             "as only partly scanned, never as clean.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="archive.check",
        label="Archive check",
        hint="Open the archives among the attachments (zip, 7z, rar, tar, gz, cab, iso and others, also one "
             "inside another), list the files in them and note a password. Only records the result; the "
             "rules decide (What objects \"File in an archive\", \"Dangerous file in an archive\", "
             "\"Archive with a password\", \"Archive not checked in full\"). Off: these objects never match.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="archive.scan",
        label="Scan unpacked files with ClamAV",
        hint="Unpack the archives and give every file inside to ClamAV as well. ClamAV calls some archives "
             "it cannot open (zip64, LZMA) clean; with this on a virus in them is found, and a message with "
             "an archive that could not be unpacked or has a password is marked as only partly scanned. "
             "Needs the archive check and the antivirus check.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="archive.max_files",
        label="Largest number of files",
        hint="Files in all archives of one message together. Above it the rest is not checked and the "
             "archive counts as not checked in full; so with the limits below.",
        type=int, default=1000, min=1, max=100000,
    ),
    SettingDef(
        key="archive.max_depth",
        label="Largest nesting",
        hint="How many archives one inside another are opened. 1: only the attachment itself.",
        type=int, default=5, min=1, max=20,
    ),
    SettingDef(
        key="archive.max_unpacked_mb",
        label="Largest unpacked size",
        hint="All files of one message together, unpacked: protection against archives that grow a "
             "thousandfold. The filter may need twice as much memory for a message with such an archive.",
        type=int, default=200, unit="MB", min=1, max=1024,
    ),
    SettingDef(
        key="archive.timeout_seconds",
        label="Archive check time limit",
        hint="For all archives of one message. When it runs out the message goes on, the archive counts as "
             "not checked in full. Never more than a third of the filter time limit.",
        type=int, default=30, unit="seconds", min=1, max=300,
    ),
    SettingDef(
        key="macros.check",
        label="Macro check",
        hint="Note whether Office documents have macros: attached, in an archive or one inside another. "
             "Only records the result; the rules decide (What objects \"Document with macros\", "
             "\"Document not checked for macros\", starter rule Office macros). The limits of the Archives "
             "tab apply. Off: these objects never match.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="checks.spam",
        label="Spam check",
        hint="Score every message (inbound and outbound) with SpamAssassin; the score is recorded and "
             "added as a header.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="spam.max_size_kb",
        label="Largest message for the spam check",
        hint="Larger messages are not scored (spam is rarely large); the verdict says so.",
        type=int, default=1024, unit="KB", min=64, max=102400,
    ),
    SettingDef(
        key="spf.check",
        label="SPF check",
        hint="Check the sender's SPF record during the SMTP session. Clients in the internal "
             "networks and in the networks without blocklist check are not checked.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="spf.fail_action",
        label="On SPF fail",
        hint="What to do when the sender's domain says the client may not send for it (SPF fail): "
             "refuse the message, or accept it and only mark it. To quarantine such mail (people can look at "
             "it, the spam model learns from what they do): switch on the rule \"SPF fail\" first, then "
             "choose \"Only mark (header)\" here.",
        type=str, default="reject", choices=("reject", "tag"),
    ),
    SettingDef(
        key="dmarc.check",
        label="DMARC check",
        hint="Check whether SPF or DKIM confirms the domain the reader sees in From, and what its owner asks "
             "to do with other mail. Only records the result; the rules decide (What object \"DMARC "
             "result\", starter rule DMARC). The result is also a feature of the spam model. Needs the SPF "
             "check; the same networks are not checked.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="dmarc.timeout_seconds",
        label="DMARC lookup time limit",
        hint="How long the filter waits for all DNS answers of one message. When they do not come, the "
             "result is \"temporary error\" (neither pass nor fail) and the message goes on.",
        type=int, default=10, unit="seconds", min=1, max=60,
    ),
    SettingDef(
        key="dns.mode",
        label="Resolver for checks",
        hint="How the gateway's own resolver (used by blocklists, SPF and the spam check) finds answers. "
             "Own recursive resolver asks the internet directly (recommended: many blocklists "
             "refuse public resolvers). Forward to the system resolvers is for networks that intercept DNS.",
        type=str, default="recursive", choices=("recursive", "forward"),
    ),
    SettingDef(
        key="av.update_mirror",
        label="Virus signature source",
        hint="Address the signature updater downloads from (https://host/path). "
             "The default is Microsoft's public ClamAV mirror; the official database.clamav.net refuses "
             "some countries. Empty: no updates.",
        type=str, default="https://packages.microsoft.com/clamav", validate=v.https_url_or_empty,
    ),
    SettingDef(
        key="spam.custom_scores",
        label="Custom scores",
        hint="Your own score for a SpamAssassin rule (e.g. BAYES_99, URIBL_BLACK): it replaces the score of "
        "that rule. Checked with spamassassin --lint before "
        "it is used; a file that does not pass is put back.",
        type=str, default="", validate=v.sa_scores,
    ),
    SettingDef(
        key="spam.custom_scores.comments",
        label="Comments of custom scores",
        hint="Comment column of the list in the console; edited together with its entries.",
        type=str, default="", validate=v.comments,
    ),
]
