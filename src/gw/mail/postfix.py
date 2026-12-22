"""Postfix configuration generated from settings (CLAUDE.md §27: nothing is edited by hand).

``mkmg postfix apply`` renders ``main.cf``, ``master.cf`` and the header checks, keeps a backup,
validates with ``postfix check``, restores the backup on failure, and reloads Postfix.

Mail path (PLAN.md §6):
  port 25: postscreen (DNSBL, limits) → smtpd (relay domains, AD policy) → queue → mkmg-in filter
  port 26: smtpd (trusted networks only) → queue → mkmg-out filter
  filter → sendmail → queue → next hop; no next hop configured → the mail waits in the queue.
  learning port (learn.enabled, ADR-0018): smtpd (learn.networks only) → queue → mkmg-learn pipe; never
  delivered, the sample becomes a spam label.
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
RECIPIENT_LIMIT = "1000"  # recipients of one message (the Postfix default for smtpd)
HEADER_CHECKS = "mkmg_header_checks"
DNSBL_SKIP = "mkmg_dnsbl_skip.cidr"
ALIASES = "lmdb:/etc/aliases"
TRANSPORT = "mkmg_transport"  # routes per domain, texthash: no postmap needed
LEARN_CLIENTS = "mkmg_learn_clients.cidr"  # who may send spam samples to the learning port
FILES = ("main.cf", "master.cf", HEADER_CHECKS, DNSBL_SKIP, TRANSPORT, LEARN_CLIENTS)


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
    dnsbl_skip_networks: tuple[str, ...] = ()
    banner: str = "ESMTP"
    banner_out: str = "ESMTP"
    greeting_name_in: str = ""
    greeting_name_out: str = ""
    helo_name_in: str = ""
    helo_name_out: str = ""
    helo_checks: bool = False
    reject_unknown_client: bool = False
    reject_unknown_sender_domain: bool = False
    smtputf8: bool = True
    max_processes_in: int = 100
    max_processes_out: int = 100
    tls_received_header: bool = False
    tls_log: bool = False
    delay_warning_hours: int = 4
    queue_lifetime_days: int = 5
    transports: tuple[tuple[str, str], ...] = ()  # (domain, [host]:port)
    delivery_hosts: tuple[tuple[str, str], ...] = ()  # (name, [host]:port) for the rule action "route"
    filter_processes: int = 4
    filter_time_limit: int = 300
    learn_port: int = 0  # 0: the learning port is off
    learn_networks: tuple[str, ...] = ()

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
            dnsbl_skip_networks=tuple(items(s.get("dnsbl.skip_networks"))),
            banner=s.get("smtp.banner"),
            banner_out=s.get("smtp.banner_out"),
            greeting_name_in=s.get("smtp.greeting_name_in"),
            greeting_name_out=s.get("smtp.greeting_name_out"),
            helo_name_in=s.get("smtp.helo_name_in"),
            helo_name_out=s.get("smtp.helo_name_out"),
            helo_checks=s.get("smtp.helo_checks") == "on",
            reject_unknown_client=s.get("smtp.reject_unknown_client") == "on",
            reject_unknown_sender_domain=s.get("smtp.reject_unknown_sender_domain") == "on",
            smtputf8=s.get("smtp.smtputf8") == "on",
            max_processes_in=s.get("smtp.max_processes_in"),
            max_processes_out=s.get("smtp.max_processes_out"),
            tls_received_header=s.get("tls.received_header") == "on",
            tls_log=s.get("tls.log") == "on",
            delay_warning_hours=s.get("queue.delay_warning_hours"),
            queue_lifetime_days=s.get("queue.lifetime_days"),
            transports=tuple((d.strip().lower(), h.strip()) for d, _, h in
                             (e.partition("=") for e in items(s.get("mail.transports")))),
        delivery_hosts=tuple((n.strip().lower(), h.strip()) for n, _, h in
                             (e.partition("=") for e in items(s.get("mail.delivery_hosts")))),
            filter_processes=s.get("filter.processes"),
            filter_time_limit=s.get("filter.time_limit_seconds"),
            learn_port=s.get("learn.port") if s.get("learn.enabled") == "on" else 0,
            learn_networks=tuple(items(s.get("learn.networks"))),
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
        # EL10 builds Postfix without Berkeley DB: hash and btree, the defaults of Postfix, do not exist there
        ("default_database_type", "lmdb"),
        ("alias_maps", ALIASES),
        ("alias_database", ALIASES),
        ("postscreen_cache_map", "lmdb:$data_directory/postscreen_cache"),
        ("address_verify_map", "lmdb:$data_directory/verify_cache"),
        # identity: local mail of the host itself stays local; nothing else is local
        ("myhostname", hostname),
        ("myorigin", "localhost"),
        ("mydestination", "localhost"),
        ("inet_interfaces", "all"),
        ("inet_protocols", "all"),
        ("mynetworks", " ".join(ms.trusted_networks) or "127.0.0.0/8"),
        # relay and next hops; an empty next hop parks mail in the queue (defer_transports)
        ("relay_domains", " ".join(ms.relay_domains)),
        # exactly the listed domains: by default Postfix adds all their subdomains, past the recipient check
        ("parent_domain_matches_subdomains", "debug_peer_list, fast_flush_domains, smtpd_access_maps"),
        ("relay_recipient_maps", ""),
        ("relay_transport", f"relay:{ms.inbound_next_hop}" if ms.inbound_next_hop else "relay"),
        # a route for one domain also uses the relay transport: parked with it while no inbound next hop
        ("transport_maps", f"texthash:/etc/postfix/{TRANSPORT}" if ms.transports else ""),
        ("default_transport", f"smtp:{ms.outbound_next_hop}" if ms.outbound_next_hop else "smtp"),
        ("defer_transports", " ".join(defer)),
        ("message_size_limit", str(ms.message_size_limit_mb * 1024 * 1024)),
        # mail to the host itself (postmaster, cron): local(8) does not run at all if this is the smaller one
        ("mailbox_size_limit", str(ms.message_size_limit_mb * 1024 * 1024 * 10)),
        # SMTP session
        # greeting on port 25 (postscreen greets with it too); port 26 overrides it in master.cf
        ("smtpd_banner", f"{ms.greeting_name_in or '$myhostname'} {ms.banner}"),
        # HELO/EHLO when delivering: the smtp transport sends to the Internet, relay overrides it in master.cf
        ("smtp_helo_name", ms.helo_name_out or "$myhostname"),
        ("smtpd_helo_required", "yes" if ms.helo_checks else "no"),
        ("smtpd_helo_restrictions",
         "permit_mynetworks, reject_invalid_helo_hostname, reject_non_fqdn_helo_hostname"
         if ms.helo_checks else ""),
        ("smtpd_client_restrictions",
         "permit_mynetworks, reject_unknown_client_hostname" if ms.reject_unknown_client else ""),
        ("disable_vrfy_command", "yes"),
        ("smtputf8_enable", "yes" if ms.smtputf8 else "no"),
        ("delay_warning_time", f"{ms.delay_warning_hours}h"),
        ("maximal_queue_lifetime", f"{ms.queue_lifetime_days}d"),
        ("bounce_queue_lifetime", f"{ms.queue_lifetime_days}d"),
        ("mkmg_in_recipient_restrictions",
         f"reject_non_fqdn_recipient, reject_unauth_destination, check_policy_service {POLICY}"),
        ("smtpd_sender_restrictions",
         "permit_mynetworks, reject_unknown_sender_domain" if ms.reject_unknown_sender_domain else ""),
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
        ("postscreen_access_list", "permit_mynetworks, cidr:/etc/postfix/" + DNSBL_SKIP),
        ("postscreen_dnsbl_sites", ", ".join(ms.dnsbl_sites)),
        ("postscreen_dnsbl_threshold", str(ms.dnsbl_threshold)),
        ("postscreen_dnsbl_action", "enforce"),
        ("postscreen_greet_action", "enforce"),
        # TLS
        ("smtpd_tls_cert_file", TLS_CERT),
        ("smtpd_tls_key_file", TLS_KEY),
        ("smtpd_tls_security_level", "may"),
        ("smtpd_tls_received_header", "yes" if ms.tls_received_header else "no"),
        ("smtpd_tls_loglevel", "1" if ms.tls_log else "0"),
        ("smtp_tls_loglevel", "1" if ms.tls_log else "0"),
        ("smtp_tls_security_level", "may"),
        # Mail from outside gets no header checks; our verdict headers are acted on only when the filter
        # re-injects (pickup → mkmg-reinject cleanup, see master.cf): log gw_id ↔ queue id, HOLD on request.
        ("header_checks", ""),
        # the same number: a message taken over SMTP normally comes to the filter in one run (ADR-0016)
        ("smtpd_recipient_limit", RECIPIENT_LIMIT),
        ("mkmg-in_destination_recipient_limit", RECIPIENT_LIMIT),
        ("mkmg-out_destination_recipient_limit", RECIPIENT_LIMIT),
        # last resort after the filter's own watchdog and a held hand-over to sendmail (120 s) (ADR-0016):
        # pipe(8) kills it and the message is deferred
        ("mkmg-in_time_limit", f"{ms.filter_time_limit + 180}s"),
        ("mkmg-out_time_limit", f"{ms.filter_time_limit + 180}s"),
        ("mkmg-learn_destination_recipient_limit", RECIPIENT_LIMIT),  # one run per sample, not per recipient
        ("mkmg-learn_time_limit", f"{ms.filter_time_limit + 180}s"),
    ]
    head = "# Generated by `mkmg postfix apply` from MK MG settings. Do not edit: changes are overwritten.\n"
    return head + "".join(f"{k} = {v}\n" for k, v in params)


# soft_bounce: whatever goes wrong with the command (no program, a crash, an unknown exit code), the message
# stays in the queue; without it Postfix returns the message to its sender (ADR-0016)
_FILTER = ("{name}   unix  -       n       n       -       {procs}       pipe\n"
           "  -o soft_bounce=yes\n"
           "  flags=Rq user=mkmg null_sender=\n"
           "  argv=" + MKMG_BIN + " filter --direction {direction} --queue-id ${{queue_id}}"
           " --client ${{client_address}} --sender=${{sender}} -- ${{recipient}}\n")

MASTER_TEMPLATE = """# Generated by `mkmg postfix apply`. Do not edit: changes are overwritten.
# service type  private unpriv  chroot  wakeup  maxproc command + args
25        inet  n       -       n       -       1       postscreen
smtpd     pass  -       -       n       -       {max_in}       smtpd
  -o syslog_name=postfix/in
  -o content_filter=mkmg-in:filter
dnsblog   unix  -       -       n       -       0       dnsblog
tlsproxy  unix  -       -       n       -       0       tlsproxy
26        inet  n       -       n       -       {max_out}       smtpd
  -o syslog_name=postfix/out
  -o content_filter=mkmg-out:filter
  -o smtpd_client_restrictions=permit_mynetworks,reject
  -o smtpd_relay_restrictions=permit_mynetworks,reject
  -o smtpd_recipient_restrictions=$mkmg_out_recipient_restrictions
  -o {{ smtpd_banner = {banner_out} }}
pickup    unix  n       -       n       60      1       pickup
  -o cleanup_service_name=mkmg-reinject
cleanup   unix  n       -       n       -       0       cleanup
mkmg-reinject unix n    -       n       -       0       cleanup
  -o header_checks=regexp:/etc/postfix/mkmg_header_checks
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
  -o smtp_helo_name={helo_in}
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
"""
# the pipe stays even with the port off: samples still queued are taken (mkmg learn ignores them when off)
_LEARN_PIPE = ("mkmg-learn unix  -       n       n       -       2       pipe\n"
               "  -o soft_bounce=yes\n"
               "  flags=Rq user=mkmg null_sender=\n"
               "  argv=" + MKMG_BIN + " learn --queue-id ${queue_id} --client ${client_address}\n")


def learn_service(port: int) -> str:
    """The learning port (ADR-0018 п. 5): only clients from the list; any recipient; nothing is delivered."""
    if not port:
        return ""
    return (f"{port}      inet  n       -       n       -       4       smtpd\n"
            "  -o syslog_name=postfix/learn\n"
            "  -o content_filter=mkmg-learn:learn\n"
            f"  -o smtpd_client_restrictions=check_client_access,cidr:/etc/postfix/{LEARN_CLIENTS},reject\n"
            "  -o smtpd_helo_restrictions=\n"
            "  -o smtpd_sender_restrictions=\n"
            f"  -o smtpd_relay_restrictions=check_client_access,cidr:/etc/postfix/{LEARN_CLIENTS},reject\n"
            "  -o smtpd_recipient_restrictions=permit\n"
            "  -o receive_override_options=no_address_mappings\n")


def master_filters(procs: int) -> str:
    return (_FILTER.format(name="mkmg-in", direction="in", procs=procs)
            + _FILTER.format(name="mkmg-out", direction="out", procs=procs) + _LEARN_PIPE)

HEADER_CHECKS_TEXT = (
    "# Generated by `mkmg postfix apply`. Used only for mail the filter re-injects (mkmg-reinject cleanup);\n"
    "# the filter removes every X-MKMG-* header that came from outside before adding its own.\n"
    "/^X-MKMG-Hold:/ HOLD\n"
    "/^X-MKMG-ID:/ INFO\n"
)


def header_checks(hosts: tuple[tuple[str, str], ...]) -> str:
    """Rule action "route": X-MKMG-Route: <name> → FILTER relay:<next hop> (mail.delivery_hosts). A name that
    is not in the list holds the message (it waits in the hold queue, never goes the usual way unasked)."""
    lines = [f"/^X-MKMG-Route: {name}$/ FILTER relay:{hop}\n" for name, hop in hosts]
    return HEADER_CHECKS_TEXT + "".join(lines) + "/^X-MKMG-Route:/ HOLD\n"


def learn_port_of(master: str) -> int:
    """The learning port in a rendered master.cf (0: off)."""
    for line in master.splitlines():
        head = line.split()
        if len(head) >= 8 and head[0].isdigit() and head[0] not in ("25", "26") and head[7] == "smtpd":
            return int(head[0])
    return 0


def render(ms: MailSettings, hostname: str) -> dict[str, str]:
    master = (MASTER_TEMPLATE.replace("{max_in}", str(ms.max_processes_in))
              .replace("{max_out}", str(ms.max_processes_out))
              .replace("{{ smtpd_banner = {banner_out} }}",
                       "{ smtpd_banner = " + f"{ms.greeting_name_out or '$myhostname'} {ms.banner_out}"
                       + " }")
              .replace("{helo_in}", ms.helo_name_in or "$myhostname")) + master_filters(ms.filter_processes) \
        + learn_service(ms.learn_port)
    skip = "# Generated by `mkmg postfix apply`: networks never checked against DNSBL.\n" + "".join(
        f"{n} permit\n" for n in ms.dnsbl_skip_networks)
    routes = "# Generated by `mkmg postfix apply`: inbound routes per domain (mail.transports).\n" + "".join(
        f"{d} relay:{h}\n" for d, h in ms.transports)
    learners = "# Generated by `mkmg postfix apply`: who may send spam samples (learn.networks).\n" + "".join(
        f"{n} OK\n" for n in ms.learn_networks)
    return {"main.cf": render_main(ms, hostname), "master.cf": master,
            HEADER_CHECKS: header_checks(ms.delivery_hosts),
            DNSBL_SKIP: skip, TRANSPORT: routes, LEARN_CLIENTS: learners}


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
    def restore() -> None:
        for name in FILES:
            if (backup / name).exists():
                shutil.copy2(backup / name, etc / name)
            else:  # a file this apply created: remove it again
                (etc / name).unlink(missing_ok=True)

    check = run(["postfix", "check"], capture_output=True, text=True, check=False)
    if check.returncode != 0:
        restore()
        return False, f"postfix check failed, previous files restored from {backup}:\n{check.stderr}"
    # the package builds it only when the service starts, not on a reload; gateway mail does not need it
    aliases = run(["postalias", ALIASES], capture_output=True, text=True, check=False)
    active = run(["systemctl", "is-active", "--quiet", "postfix"], check=False).returncode == 0
    if active:
        reload = run(["systemctl", "reload", "postfix"], capture_output=True, text=True, check=False)
        if reload.returncode != 0:
            restore()
            run(["systemctl", "reload", "postfix"], check=False)
            return False, f"postfix reload failed, previous files restored from {backup}:\n{reload.stderr}"
    state = "reloaded" if active else "not running"
    note = f"; /etc/aliases NOT read: {aliases.stderr.strip()}" if aliases.returncode else ""
    return True, f"applied (backup {backup}); postfix {state}{note}"
