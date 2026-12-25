"""Who may send and how (ADR-0044 – 0047): TLS per domain, senders without the checks on receipt, the limit
for one sender, the second factor of the console."""

from __future__ import annotations

from gw.settings import validators as v
from gw.settings.registry import SettingDef

_COMMENT = "Comment column of the list in the console; edited together with its entries."

ACCESS_DEFS = [
    # --- TLS per domain (ADR-0044) --------------------------------------------------------------------
    SettingDef(
        key="tls.domains",
        label="Domains that need TLS",
        hint="With everybody else TLS is used whenever the other side can, and mail goes without it when it "
             "cannot. For the domains here it does not: outgoing mail waits in the queue and is returned to "
             "its sender in the end, incoming mail is asked to come again. Exactly the domain, without its "
             "subdomains.",
        type=str, default="", validate=v.tls_domains,
    ),
    SettingDef(key="tls.domains.comments", label="Comments of domains that need TLS", hint=_COMMENT,
               type=str, default="", validate=v.comments),
    # --- checks on receipt (ADR-0045) -----------------------------------------------------------------
    SettingDef(
        key="smtp.skip_senders",
        label="Senders without checks on receipt",
        hint="Addresses, domains and *.domain (with subdomains), one per row. For them SPF, the sender "
             "domain and the name of the sending server are not checked on "
             "receipt. A sender address is easy to forge, so the antivirus, the spam check and the rules "
             "work as usual. Blocklists are asked before the sender is known: use the networks above.",
        type=str, default="", validate=v.sender_list,
    ),
    SettingDef(key="smtp.skip_senders.comments", label="Comments of senders without checks on receipt",
               hint=_COMMENT, type=str, default="", validate=v.comments),
    # --- one sender (ADR-0046) ------------------------------------------------------------------------
    SettingDef(
        key="out.sender_limit",
        label="Outgoing recipients per sender",
        hint="At most this many recipients from one sender address in the period below: a stolen mailbox "
             "cannot send spam to everybody. Recipients are counted, not messages. 0: no limit.",
        type=int, default=0, unit="recipients", min=0, max=100000,
    ),
    SettingDef(
        key="out.sender_limit_minutes",
        label="Period of the sender limit",
        hint="The recipients of the last so many minutes are counted.",
        type=int, default=60, unit="minutes", min=1, max=1440,
    ),
    SettingDef(
        key="out.sender_limit_action",
        label="When a sender is over the limit",
        hint="Delay: your mail server is asked to try again, and does so until the time of "
             "its own queue is over. Block: everything from "
             "this sender is refused, and the person gets a non-delivery report, until an administrator "
             "unblocks the sender below.",
        type=str, default="delay", choices=("delay", "block"),
    ),
    SettingDef(
        key="out.sender_limit_notice",
        label="Tell the administrator",
        hint="One message to the administrator address when a sender goes over the limit: for a delayed one "
             "at most once a day.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="out.sender_limit_skip",
        label="Senders without a limit",
        hint="Addresses, domains and *.domain (with subdomains), one per row: newsletters, monitoring and "
             "other programs that send a lot.",
        type=str, default="", validate=v.sender_list,
    ),
    # --- the second factor of the console (ADR-0047) --------------------------------------------------
    SettingDef(
        key="mfa.url",
        label="Address of MK 2FA",
        hint="For example https://2fa.example.local: the address of its panel. Empty: no second factor. When "
             "MK 2FA does not answer, accounts with a second factor cannot sign in.",
        type=str, default="", validate=v.https_url_or_empty,
    ),
    SettingDef(
        key="mfa.ca",
        label="Certificate authority of MK 2FA",
        hint="Certificate in PEM form that signed the certificate of MK 2FA, or that certificate itself. "
             "Empty: the authorities this server trusts.",
        type=str, default="", multiline=True, validate=v.pem_or_empty,
    ),
    SettingDef(
        key="mfa.timeout_seconds",
        label="Wait for an answer of MK 2FA",
        hint="Without an answer in this time the request is repeated once.",
        type=int, default=10, unit="seconds", min=3, max=20,
    ),
]
