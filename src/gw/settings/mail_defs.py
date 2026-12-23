"""Mail path settings (stage 1b): receiving on 25/26, relay, limits, DNSBL, Active Directory.

Defaults are safe for a fresh install: no relay domains (nothing is accepted for relay), no next hop
(accepted mail waits in the queue instead of leaving the host), no DNSBL sites, and the
AD recipient check switched on — while AD is not configured it answers 450, never 550.
Site values (domains, networks, servers, accounts) are set per installation, never in code.
"""

from __future__ import annotations

from gw.settings import validators as v
from gw.settings.registry import SettingDef

# Users, groups and contacts with any address attribute; disabled accounts are included on purpose
# (their mail is usually still accepted and forwarded by the mail server).
AD_FILTER_DEFAULT = "(|(mail=*)(proxyAddresses=smtp:*)(userPrincipalName=*))"

MAIL_DEFS = [
    SettingDef(
        key="mail.port_in",
        label="Inbound port",
        hint="TCP port for mail from the internet. Other servers always send to "
        "25: "
        "choose another port only when a router or a firewall forwards 25 to it.",
        type=int,
        default=25,
        min=1,
        max=65535,
        validate=v.service_port,
    ),
    SettingDef(
        key="mail.port_out",
        label="Outbound port",
        hint="TCP port for mail from your own servers. After a change, set the "
        "same port "
        "in the send connector of your mail server.",
        type=int,
        default=26,
        min=1,
        max=65535,
        validate=v.service_port,
    ),
    # --- identity and routing -------------------------------------------------------------------
    SettingDef(
        key="mail.hostname",
        label="Gateway host name",
        hint="Fully qualified name the gateway uses in the SMTP greeting. Empty: the system host name, "
             "if it is fully qualified.",
        type=str, default="", validate=v.hostname_or_empty,
    ),
    SettingDef(
        key="mail.relay_domains",
        label="Accepted domains",
        hint="Domains the gateway accepts inbound mail for on the inbound port, one per row. "
             "Mail for any other domain is refused, a subdomain too: list it in its own row.",
        type=str, default="", validate=v.domain_list,
    ),
    SettingDef(
        key="mail.trusted_networks",
        label="Internal mail servers",
        hint="Networks allowed to send outbound mail through the outbound port, one per row (e.g. "
        "10.0.0.0/8).",
        type=str, default="127.0.0.0/8", validate=v.network_list,
    ),
    SettingDef(
        key="mail.inbound_next_hop",
        label="Inbound next hop",
        hint="Where checked inbound mail goes: host name or IP address and port (25 if empty). "
             "Empty host: mail waits in the queue.",
        type=str, default="", validate=v.next_hop,
    ),
    SettingDef(
        key="mail.outbound_next_hop",
        label="Outbound next hop",
        hint="Where checked outbound mail goes: host name or IP address and port (25 if empty). Empty host: "
             "mail waits in the queue (the gateway does not deliver to the internet by itself).",
        type=str, default="", validate=v.next_hop,
    ),
    SettingDef(
        key="mail.message_size_limit_mb",
        label="Maximum message size",
        hint="Larger messages are refused during the SMTP session.",
        type=int, default=50, unit="MB", min=1, max=1024,
    ),
    # --- connection limits per client IP (inbound port) ----------------------------------------
    SettingDef(
        key="smtp.conn_count_limit",
        label="Simultaneous connections per IP",
        hint="How many connections one client IP may keep open at once. 0 turns the limit off.",
        type=int, default=50, min=0, max=10000,
    ),
    SettingDef(
        key="smtp.conn_rate_limit",
        label="Connections per minute per IP",
        hint="How many new connections one client IP may open per minute. 0 turns the limit off.",
        type=int, default=60, unit="per minute", min=0, max=100000,
    ),
    SettingDef(
        key="smtp.message_rate_limit",
        label="Messages per minute per IP",
        hint="How many messages one client IP may send per minute. 0 turns the limit off.",
        type=int, default=0, unit="per minute", min=0, max=100000,
    ),
    # --- DNSBL on connect (postscreen) ---------------------------------------------------------
    SettingDef(
        key="dnsbl.sites",
        label="DNS blocklists",
        hint="Lists asked when a client connects (postscreen). Each list that knows the client adds its "
             "weight; a negative weight (allowlist) subtracts. Return codes: only these answers count "
             "(empty: any), four parts, e.g. 127.0.0.2, a range 127.0.0.[2..11] or choices "
             "127.0.0.[2;4]. Weight from -20 to 20; each zone with the same codes once. No rows: no "
             "blocklist check. Add from the known lists below or your own. A client that has just passed the "
             "check is not asked about again for up to an hour, also after a change here.",
        type=str, default="", validate=v.dnsbl_sites,
    ),
    SettingDef(
        key="dnsbl.sites.comments",
        label="Comments of DNS blocklists",
        hint="Comment column of the list in the console; edited together with its entries.",
        type=str, default="", validate=v.comments,
    ),
    SettingDef(
        key="dnsbl.threshold",
        label="Blocklist score to refuse on connect",
        hint="A client whose combined weight reaches this value is refused before it may send (postscreen); "
             "the message never reaches the gateway, the refusal is shown in the Tracking Center. With the "
             "weights of the known lists, 3 is usual: Spamhaus alone, or two smaller lists together.",
        type=int, default=1, min=1, max=100,
    ),
    SettingDef(
        key="dnsbl.mark_threshold",
        label="Blocklist score for the rules",
        hint="A client below the refusal score but at or above this one is accepted; the filter asks the "
             "same lists and the rules decide (What object \"Blocklist score at least\", starter rule DNSBL: "
             "spam quarantine; change it to block or a tag). The score is also a feature of the spam model. "
             "0: the filter does not ask the lists. Not above the refusal score.",
        type=int, default=0, min=0, max=100,
    ),
    SettingDef(
        key="dnsbl.timeout_seconds",
        label="Blocklist lookup time limit",
        hint="How long the filter waits for the blocklists of one message (all asked at once). A list that "
             "does not answer in time counts as unanswered; the message goes on (postscreen waits 10 s).",
        type=int, default=10, unit="seconds", min=1, max=60,
    ),
    SettingDef(
        key="tracking.reject_days",
        label="Keep refusals on receipt for",
        hint="How long the Tracking Center keeps the messages refused before they were accepted (blocklists, "
             "unknown recipient, SPF, limits).",
        type=int, default=30, unit="days", min=1, max=365,
    ),
    SettingDef(
        key="tracking.subject",
        label="Keep message subjects",
        hint="The Tracking Center shows the subject of every message and finds messages by it. Everyone who "
             "may open the Tracking Center sees the subjects. Off: new subjects are not kept, those already "
             "kept are erased within a day; a message held in the quarantine keeps its subject.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="tracking.subject_days",
        label="Keep subjects for",
        hint="Then the subject is erased once a day; the record of the message stays. Also applies to "
             "messages that have left the quarantine. Backups keep subjects until the backup itself is "
             "deleted.",
        type=int, default=30, unit="days", min=1, max=365,
    ),
    SettingDef(
        key="tracking.message_days",
        label="Keep records of messages for",
        hint="Then the record is deleted once a day with its recipients, check results and rule hits: the "
             "message is gone from the Tracking Center and the statistics. A message held in the quarantine "
             "or possibly still in the queue keeps its record. The statistics show up to 90 days.",
        type=int, default=90, unit="days", min=7, max=3650,
    ),
    SettingDef(
        key="tracking.action_days",
        label="Keep actions on messages for",
        hint="Who released or deleted a quarantined message and when (Audit Log, lower table). What the spam "
             "model learned from these actions stays.",
        type=int, default=365, unit="days", min=7, max=3650,
    ),
    # --- SMTP session options Mail Proxy → Options (pmg.conf, section mail) ---------------
    SettingDef(
        key="smtp.greeting_name_in",
        label="Greeting host name, inbound port",
        hint="Host name at the start of the SMTP greeting (220) that mail servers from the Internet see. "
             "Empty: the gateway host name.",
        type=str, default="", validate=v.hostname_or_empty,
    ),
    SettingDef(
        key="smtp.banner",
        label="Greeting text, inbound port",
        hint="Text after the host name in the SMTP greeting on the inbound port.",
        type=str, default="ESMTP", validate=v.banner,
    ),
    SettingDef(
        key="smtp.greeting_name_out",
        label="Greeting host name, outbound port",
        hint="Host name at the start of the SMTP greeting that your own mail servers see on the outbound "
        "port. "
             "Empty: the gateway host name.",
        type=str, default="", validate=v.hostname_or_empty,
    ),
    SettingDef(
        key="smtp.banner_out",
        label="Greeting text, outbound port",
        hint="Text after the host name in the SMTP greeting on the outbound port.",
        type=str, default="ESMTP", validate=v.banner,
    ),
    SettingDef(
        key="smtp.helo_name_in",
        label="HELO/EHLO name, delivery inward",
        hint="Name the gateway gives in HELO/EHLO when it passes inbound mail to your next mail server. "
             "Empty: the gateway host name.",
        type=str, default="", validate=v.hostname_or_empty,
    ),
    SettingDef(
        key="smtp.helo_name_out",
        label="HELO/EHLO name, delivery to the Internet",
        hint="Name the gateway gives in HELO/EHLO when it sends outbound mail. Receivers compare it with the "
             "reverse DNS (PTR) of the gateway's public address. Empty: the gateway host name.",
        type=str, default="", validate=v.hostname_or_empty,
    ),
    SettingDef(
        key="smtp.helo_checks",
        label="HELO checks",
        hint="Require HELO and turn away clients whose HELO name is not a valid, fully qualified host "
             "name.",
        type=str, default="off", choices=("on", "off"),
    ),
    SettingDef(
        key="smtp.reject_unknown_client",
        label="Check reverse DNS of clients",
        hint="Turn away clients whose IP address has no matching host name in DNS; they are told to "
             "retry later (450). Many legitimate small servers fail this check.",
        type=str, default="off", choices=("on", "off"),
    ),
    SettingDef(
        key="smtp.reject_unknown_sender_domain",
        label="Check sender domain in DNS",
        hint="Turn away mail whose sender domain has no DNS record; usually answered with 450, "
             "retry later.",
        type=str, default="off", choices=("on", "off"),
    ),
    SettingDef(
        key="smtp.smtputf8",
        label="International addresses (SMTPUTF8)",
        hint="Accept mail with non-ASCII addresses.",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="smtp.max_processes_in",
        label="Inbound SMTP processes",
        hint="Most simultaneous inbound SMTP sessions on the inbound port.",
        type=int, default=100, min=3, max=100,
    ),
    SettingDef(
        key="smtp.max_processes_out",
        label="Outbound SMTP processes",
        hint="Most simultaneous outbound SMTP sessions on the outbound port.",
        type=int, default=100, min=3, max=100,
    ),
    SettingDef(
        key="tls.received_header",
        label="TLS details in Received header",
        hint="Record the TLS protocol and cipher of the incoming connection in the Received header.",
        type=str, default="off", choices=("on", "off"),
    ),
    SettingDef(
        key="tls.log",
        label="Log TLS sessions",
        hint="Write a summary of each TLS handshake to the mail log.",
        type=str, default="off", choices=("on", "off"),
    ),
    SettingDef(
        key="queue.delay_warning_hours",
        label="Delay warning",
        hint="Tell the sender when a message could not be delivered for this long. 0: no warning.",
        type=int, default=4, unit="hours", min=0, max=240,
    ),
    SettingDef(
        key="queue.lifetime_days",
        label="Queue lifetime",
        hint="How long an undeliverable message is retried before it is returned to the sender.",
        type=int, default=5, unit="days", min=1, max=100,
    ),
    SettingDef(
        key="dnsbl.skip_networks",
        label="Networks without blocklist check",
        hint="Client networks that are never checked against the blocklists, one per row.",
        type=str, default="", validate=v.network_list,
    ),
    # --- Active Directory recipient check ------------------------------------------------------
    SettingDef(
        key="ad.recipient_check",
        label="Check recipients in Active Directory",
        hint="Inbound mail for an address that is not in the mailbox list downloaded from AD is deferred "
             "(450) until the next download; if that download still lacks the address, it is refused (550).",
        type=str, default="on", choices=("on", "off"),
    ),
    SettingDef(
        key="ad.servers",
        label="Domain controllers",
        hint="Host names of domain controllers, optionally with :port, one per row. They are tried in "
             "order.",
        type=str, default="", validate=v.ad_servers,
    ),
    SettingDef(
        key="ad.security",
        label="Connection security",
        hint="How the connection to AD is protected. Without encryption the service account password "
             "crosses the network in clear text: use it only in a lab.",
        type=str, default="ldaps", choices=("ldaps", "starttls", "none"),
    ),
    SettingDef(
        key="ad.base_dn",
        label="Search base",
        hint="Where in the directory recipients are searched, e.g. DC=example,DC=local.",
        type=str, default="", validate=v.dn_or_empty,
    ),
    SettingDef(
        key="ad.bind_user",
        label="Service account",
        hint="Read-only account used to search the directory, e.g. svc-mail@example.local. "
             "Its password is kept in a file on the server, not in the database.",
        type=str, default="",
    ),
    SettingDef(
        key="ad.sync_filter",
        label="Mailbox search filter",
        hint="LDAP filter for the objects whose addresses are downloaded (mail, proxyAddresses, "
             "userPrincipalName). Only addresses in the accepted domains are kept.",
        type=str, default=AD_FILTER_DEFAULT, validate=v.ldap_filter,
    ),
    SettingDef(
        key="ad.timeout_seconds",
        label="AD request timeout",
        hint="A domain controller that does not answer in time counts as unavailable; "
             "the download is retried at the next interval and the previous list is kept.",
        type=int, default=30, unit="seconds", min=1, max=600,
    ),
    SettingDef(
        key="ad.sync_interval_minutes",
        label="Mailbox list download interval",
        hint="How often the list of mailboxes is downloaded from AD. A new mailbox starts receiving "
             "mail after the next download; until then senders are asked to retry (450).",
        type=int, default=15, unit="minutes", min=1, max=1440,
    ),
    SettingDef(
        key="ad.max_list_age_hours",
        label="Maximum age of the mailbox list",
        hint="When the last successful download is older than this, mail for addresses that are not "
             "in the list is deferred (450) instead of refused (550).",
        type=int, default=24, unit="hours", min=1, max=720,
    ),
    SettingDef(
        key="ad.sync_max_drop_percent",
        label="Largest allowed drop in the list",
        hint="A download with this many percent fewer addresses than the previous list is refused "
             "and the previous list is kept (protects against a wrong filter or a partial answer).",
        type=int, default=50, unit="%", min=1, max=100,
    ),
]
