"""Postfix configuration generated from settings (CLAUDE.md §27: nothing is edited by hand).

``mkmg postfix apply`` renders ``main.cf``, ``master.cf`` and the header checks, keeps a backup,
validates with ``postfix check``, restores the backup on failure, and reloads Postfix.

Mail path (PLAN.md §6):
  port 25: postscreen (DNSBL, limits) → smtpd (relay domains, AD policy) → queue → mkmg-in filter
  port 26: smtpd (trusted networks only) → queue → mkmg-out filter
  filter → sendmail → queue → next hop; no next hop configured → the mail waits in the queue.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from gw.settings.validators import items

POLICY = "inet:127.0.0.1:10040"
MKMG_BIN = "/opt/mkmg/current/venv/bin/mkmg"
TLS_CERT = "/etc/mkmg/tls/smtp.crt"
TLS_KEY = "/etc/mkmg/tls/smtp.key"
HEADER_CHECKS = "mkmg_header_checks"
FILES = ("main.cf", "master.cf", HEADER_CHECKS)


@dataclass(frozen=True)
class MailSettings:
    hostname: str
    relay_domains: tuple[str, ...]
    trusted_networks: tuple[str, ...]
    inbound_next_hop: str
    outbound_next_hop: str
    message_size_limit_mb: int
    conn_count_limit: int
    conn_rate_limit: int
    message_rate_limit: int
    dnsbl_sites: tuple[str, ...]
    dnsbl_threshold: int

    @classmethod
    def from_service(cls, s) -> MailSettings:
        return cls(
            hostname=s.get("mail.hostname"),
            relay_domains=tuple(items(s.get("mail.relay_domains"))),
            trusted_networks=tuple(items(s.get("mail.trusted_networks"))),
            inbound_next_hop=s.get("mail.inbound_next_hop"),
            outbound_next_hop=s.get("mail.outbound_next_hop"),
            message_size_limit_mb=s.get("mail.message_size_limit_mb"),
            conn_count_limit=s.get("smtp.conn_count_limit"),
            conn_rate_limit=s.get("smtp.conn_rate_limit"),
            message_rate_limit=s.get("smtp.message_rate_limit"),
            dnsbl_sites=tuple(items(s.get("dnsbl.sites"))),
            dnsbl_threshold=s.get("dnsbl.threshold"),
        )


def resolve_hostname(configured: str) -> str:
    name = configured or socket.getfqdn()
    if "." not in name:
        raise ValueError(f"host name {name!r} is not fully qualified: set mail.hostname")
    return name


def render_main(ms: MailSettings, hostname: str) -> str:
    defer = []
    if not ms.inbound_next_hop:
        defer.append("relay")
    if not ms.outbound_next_hop:
        defer.append("smtp")
    params: list[tuple[str, str]] = [
        ("compatibility_level", "3.8"),
        ("queue_directory", "/var/spool/postfix"),
        ("command_directory", "/usr/sbin"),
        ("daemon_directory", "/usr/libexec/postfix"),
        ("data_directory", "/var/lib/postfix"),
        ("meta_directory", "/etc/postfix"),
        ("shlib_directory", "/usr/lib64/postfix"),
        ("mail_owner", "postfix"),
        ("setgid_group", "postdrop"),
        ("sendmail_path", "/usr/sbin/sendmail.postfix"),
        ("newaliases_path", "/usr/bin/newaliases.postfix"),
        ("mailq_path", "/usr/bin/mailq.postfix"),
        ("alias_maps", "hash:/etc/aliases"),
        ("alias_database", "hash:/etc/aliases"),
        # identity: local mail of the host itself stays local; nothing else is local
        ("myhostname", hostname),
        ("myorigin", "localhost"),
        ("mydestination", "localhost"),
        ("inet_interfaces", "all"),
        ("inet_protocols", "all"),
        ("mynetworks", " ".join(ms.trusted_networks) or "127.0.0.0/8"),
        # relay and next hops; an empty next hop parks mail in the queue (defer_transports)
        ("relay_domains", " ".join(ms.relay_domains)),
        ("relay_recipient_maps", ""),
        ("relay_transport", f"relay:{ms.inbound_next_hop}" if ms.inbound_next_hop else "relay"),
        ("default_transport", f"smtp:{ms.outbound_next_hop}" if ms.outbound_next_hop else "smtp"),
        ("defer_transports", " ".join(defer)),
        ("message_size_limit", str(ms.message_size_limit_mb * 1024 * 1024)),
        # SMTP session
        ("smtpd_banner", "$myhostname ESMTP"),
        ("smtpd_helo_required", "yes"),
        ("disable_vrfy_command", "yes"),
        ("mkmg_in_recipient_restrictions",
         f"reject_non_fqdn_recipient, reject_unauth_destination, check_policy_service {POLICY}"),
        ("mkmg_out_recipient_restrictions", f"check_policy_service {POLICY}, permit_mynetworks, reject"),
        ("smtpd_relay_restrictions", "reject_unauth_destination"),
        ("smtpd_recipient_restrictions", "$mkmg_in_recipient_restrictions"),
        ("smtpd_policy_service_default_action", "451 4.3.5 Policy service unavailable, try again later"),
        # limits per client IP
        ("anvil_rate_time_unit", "60s"),
        ("smtpd_client_connection_count_limit", str(ms.conn_count_limit)),
        ("smtpd_client_connection_rate_limit", str(ms.conn_rate_limit)),
        ("smtpd_client_message_rate_limit", str(ms.message_rate_limit)),
        # postscreen: DNSBL on connect
        ("postscreen_access_list", "permit_mynetworks"),
        ("postscreen_dnsbl_sites", ", ".join(ms.dnsbl_sites)),
        ("postscreen_dnsbl_threshold", str(ms.dnsbl_threshold)),
        ("postscreen_dnsbl_action", "enforce"),
        ("postscreen_greet_action", "enforce"),
        # TLS
        ("smtpd_tls_cert_file", TLS_CERT),
        ("smtpd_tls_key_file", TLS_KEY),
        ("smtpd_tls_security_level", "may"),
        ("smtp_tls_security_level", "may"),
        # filter hand-off: every pass through cleanup logs our id with the queue id
        ("header_checks", f"regexp:/etc/postfix/{HEADER_CHECKS}"),
        ("mkmg-in_destination_recipient_limit", "100"),
        ("mkmg-out_destination_recipient_limit", "100"),
    ]
    head = "# Generated by `mkmg postfix apply` from MK MG settings. Do not edit: changes are overwritten.\n"
    return head + "".join(f"{k} = {v}\n" for k, v in params)


_FILTER = ("{name}   unix  -       n       n       -       4       pipe\n"
           "  flags=Rq user=mkmg null_sender=\n"
           "  argv=" + MKMG_BIN + " filter --direction {direction} --queue-id ${{queue_id}}"
           " --client ${{client_address}} -f ${{sender}} -- ${{recipient}}\n")

MASTER = """# Generated by `mkmg postfix apply`. Do not edit: changes are overwritten.
# service type  private unpriv  chroot  wakeup  maxproc command + args
25        inet  n       -       n       -       1       postscreen
smtpd     pass  -       -       n       -       -       smtpd
  -o syslog_name=postfix/in
  -o content_filter=mkmg-in:filter
dnsblog   unix  -       -       n       -       0       dnsblog
tlsproxy  unix  -       -       n       -       0       tlsproxy
26        inet  n       -       n       -       -       smtpd
  -o syslog_name=postfix/out
  -o content_filter=mkmg-out:filter
  -o smtpd_client_restrictions=permit_mynetworks,reject
  -o smtpd_relay_restrictions=permit_mynetworks,reject
  -o smtpd_recipient_restrictions=$mkmg_out_recipient_restrictions
pickup    unix  n       -       n       60      1       pickup
cleanup   unix  n       -       n       -       0       cleanup
qmgr      unix  n       -       n       300     1       qmgr
tlsmgr    unix  -       -       n       1000?   1       tlsmgr
rewrite   unix  -       -       n       -       -       trivial-rewrite
bounce    unix  -       -       n       -       0       bounce
defer     unix  -       -       n       -       0       bounce
trace     unix  -       -       n       -       0       bounce
verify    unix  -       -       n       -       1       verify
flush     unix  n       -       n       1000?   0       flush
proxymap  unix  -       -       n       -       -       proxymap
proxywrite unix -       -       n       -       1       proxymap
smtp      unix  -       -       n       -       -       smtp
relay     unix  -       -       n       -       -       smtp
  -o syslog_name=postfix/relay
showq     unix  n       -       n       -       -       showq
error     unix  -       -       n       -       -       error
retry     unix  -       -       n       -       -       error
discard   unix  -       -       n       -       -       discard
local     unix  -       n       n       -       -       local
virtual   unix  -       n       n       -       -       virtual
lmtp      unix  -       -       n       -       -       lmtp
anvil     unix  -       -       n       -       1       anvil
scache    unix  -       -       n       -       1       scache
postlog   unix-dgram n  -       n       -       1       postlogd
""" + _FILTER.format(name="mkmg-in", direction="in") + _FILTER.format(name="mkmg-out", direction="out")

HEADER_CHECKS_TEXT = (
    "# Generated by `mkmg postfix apply`. Logs our id with each queue id.\n/^X-MKMG-ID:/ INFO\n"
)


def render(ms: MailSettings, hostname: str) -> dict[str, str]:
    return {"main.cf": render_main(ms, hostname), "master.cf": MASTER, HEADER_CHECKS: HEADER_CHECKS_TEXT}


def apply(files: dict[str, str], etc: Path, backup_root: Path, run=subprocess.run) -> tuple[bool, str]:
    """Write the files with a backup; validate; restore the backup if Postfix rejects them."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    backup = backup_root / stamp
    backup.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        if (etc / name).exists():
            shutil.copy2(etc / name, backup / name)
    for name, body in files.items():
        tmp = etc / f".{name}.mkmg-new"
        tmp.write_text(body, encoding="utf-8")
        tmp.chmod(0o644)
        tmp.replace(etc / name)
    check = run(["postfix", "check"], capture_output=True, text=True, check=False)
    if check.returncode != 0:
        for name in FILES:
            if (backup / name).exists():
                shutil.copy2(backup / name, etc / name)
            elif name == HEADER_CHECKS:
                (etc / name).unlink(missing_ok=True)
        return False, f"postfix check failed, previous files restored from {backup}:\n{check.stderr}"
    active = run(["systemctl", "is-active", "--quiet", "postfix"], check=False).returncode == 0
    if active:
        run(["systemctl", "reload", "postfix"], check=True)
    state = "reloaded" if active else "not running"
    return True, f"applied (backup {backup}); postfix {state}"
