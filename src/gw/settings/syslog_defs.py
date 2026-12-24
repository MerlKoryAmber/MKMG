"""Events for an external syslog server or SIEM (ADR-0039)."""

from __future__ import annotations

from gw.settings import validators as v
from gw.settings.registry import SettingDef

ON_OFF = ("on", "off")


def _pem(value: str) -> str | None:
    if not value:
        return None
    import re

    from cryptography import x509

    if set(re.findall(r"-----BEGIN ([^-]*)-----", value)) != {"CERTIFICATE"}:  # a private key among them
        return "expected certificates in PEM form and nothing else"
    try:
        x509.load_pem_x509_certificates(value.encode("ascii"))
    except ValueError:  # UnicodeEncodeError is one too
        return "expected certificates in PEM form"
    return None


def _switch(key: str, label: str, hint: str, default: str = "on") -> SettingDef:
    return SettingDef(key=f"syslog.{key}", label=label, hint=hint, type=str, default=default, choices=ON_OFF)


SYSLOG_DEFS = [
    _switch("enabled", "Send events", "On: events from now on go to the server below.", "off"),
    SettingDef(key="syslog.host", label="Server",
               hint="Host name or IP address of the syslog server or SIEM.", type=str, default="",
               validate=v.host_or_empty),
    SettingDef(key="syslog.port", label="Port of the server",
               hint="Usually 514 for UDP and TCP, 6514 for TLS.", type=int, default=514, min=1, max=65535),
    SettingDef(key="syslog.protocol", label="Protocol",
               hint="UDP: lost events are not noticed. TCP: events wait here while the server is down, but "
               "travel in clear text. TLS: the same, encrypted.",
               type=str, default="tcp", choices=("udp", "tcp", "tls")),
    SettingDef(key="syslog.format", label="Format of events",
               hint="JSON suits Graylog, ELK and Wazuh; CEF suits most corporate SIEM systems.",
               type=str, default="json", choices=("json", "cef")),
    SettingDef(key="syslog.framing", label="Events are separated by",
               hint="For TCP and TLS. Change it only if the server shows several events as one.",
               type=str, default="newline", choices=("newline", "length")),
    SettingDef(key="syslog.facility", label="Syslog facility", hint="The server may sort events by it.",
               type=str, default="local0", choices=tuple(f"local{i}" for i in range(8))),
    SettingDef(key="syslog.tls_ca", label="Certificate authority of the server",
               hint="For TLS: certificate in PEM form that signed the certificate of the server, or that "
               "certificate itself. Empty: the authorities this server trusts.",
               type=str, default="", multiline=True, validate=_pem),
    SettingDef(key="syslog.tls_name", label="Name in the certificate",
               hint="For TLS: fill it in when the certificate has another name than the server above.",
               type=str, default="", validate=v.host_or_empty),
    _switch("send_messages", "Messages",
            "One event per message with its result: delivered, quarantined, blocked."),
    _switch("send_rejects", "Refusals on receipt",
            "One event per refused recipient: blocklists, unknown addresses, limits."),
    _switch("send_quarantine", "Actions in the quarantine", "Released, deleted, marked as spam or not spam."),
    _switch("send_logins", "Sign-ins", "Sign-ins to the console and the quarantine, also failed ones."),
    _switch("send_admin", "Actions of administrators", "Changes of rules, settings, accounts, network."),
    _switch("send_postfix", "Postfix log",
            "The raw log of the mail service: several lines per message.", "off"),
    _switch("subject", "Subject of messages",
            "On: events of messages have the subject. It is personal data and leaves this server.", "off"),
    SettingDef(key="syslog.max_pending", label="Events kept while the server is down",
               hint="When more are waiting, the oldest are dropped; this page shows how many.",
               type=int, default=200000, unit="events", min=1000, max=5000000),
]
