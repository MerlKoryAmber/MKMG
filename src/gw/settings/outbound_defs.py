"""Outbound settings (stage 6, ADR-0014): DKIM signing, notices, routes, sender-domain rate
limit."""

from __future__ import annotations

from gw.settings import validators as v
from gw.settings.registry import SettingDef

OUTBOUND_DEFS = [
    SettingDef(
        key="dkim.sign",
        label="Sign outgoing mail with DKIM",
        hint="Add a DKIM signature to messages leaving through port 26. Turn on only "
        "after the key is generated and its public part is published in DNS. While on and the key is "
        "missing, "
        "outgoing mail waits in the queue.",
        type=str,
        default="off",
        choices=("on", "off"),
    ),
    SettingDef(
        key="dkim.selector",
        label="DKIM selector",
        hint="Name of the key in DNS: the record is published at <selector>._domainkey.<domain>.",
        type=str,
        default="mkmg",
        validate=v.dkim_selector,
    ),
    SettingDef(
        key="dkim.sign_all",
        label="Sign all our domains",
        hint="On: sign mail from every accepted domain. Off: only from the domains in the list below.",
        type=str,
        default="on",
        choices=("on", "off"),
    ),
    SettingDef(
        key="dkim.domains",
        label="Domains to sign",
        hint="Used when signing all our domains is off: sender domains to sign, one per row.",
        type=str,
        default="",
        validate=v.domain_list,
    ),
    SettingDef(
        key="dkim.key_bits",
        label="DKIM key size",
        hint="Size of a newly generated RSA key. 2048 is the usual choice; some DNS panels cannot hold 4096.",
        type=int,
        default=2048,
        unit="bits",
        choices=(1024, 2048, 4096),
    ),
    SettingDef(
        key="notify.admin_address",
        label="Administrator address for notices",
        hint="Where rule notices addressed to the administrator go (for example the outbound virus rule). "
        "Empty: such notices are not sent.",
        type=str,
        default="",
        validate=v.email_or_empty,
    ),
    SettingDef(
        key="mail.transports",
        label="Routes per domain",
        hint="Inbound next hop for single domains: domain, host and port (25 if empty). "
        "Domains without a route use the inbound next hop.",
        type=str,
        default="",
        validate=v.transports,
    ),
    SettingDef(
        key="mail.delivery_hosts",
        label="Delivery hosts",
        hint="Hosts a rule can send a message to instead of the usual next hop (action \"Deliver via\"; "
        "other gateway: alternate destination): name, host and port (25 if empty). A host that is unreachable "
        "keeps the message in the queue.",
        type=str,
        default="",
        validate=v.delivery_hosts,
    ),
    SettingDef(
        key="out.rate_limit_per_domain",
        label="Outgoing messages per sender domain",
        hint="At most this many messages a minute from one sender domain through port 26; more are refused "
        "with a temporary error (the sender's server retries). 0: no limit.",
        type=int,
        default=0,
        unit="per minute",
        min=0,
        max=100000,
    ),
    SettingDef(
        key="mail.relay_domains.comments",
        label="Comments of accepted domains",
        hint="Comment column of the list in the console; edited together with its entries.",
        type=str, default="", validate=v.comments,
    ),
    SettingDef(
        key="mail.trusted_networks.comments",
        label="Comments of internal mail servers",
        hint="Comment column of the list in the console; edited together with its entries.",
        type=str, default="", validate=v.comments,
    ),
    SettingDef(
        key="dnsbl.skip_networks.comments",
        label="Comments of networks without blocklist check",
        hint="Comment column of the list in the console; edited together with its entries.",
        type=str, default="", validate=v.comments,
    ),
    SettingDef(
        key="mail.transports.comments",
        label="Comments of routes per domain",
        hint="Comment column of the list in the console; edited together with its entries.",
        type=str, default="", validate=v.comments,
    ),
    SettingDef(
        key="mail.delivery_hosts.comments",
        label="Comments of delivery hosts",
        hint="Comment column of the list in the console; edited together with its entries.",
        type=str, default="", validate=v.comments,
    ),
]
