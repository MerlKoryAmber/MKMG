"""Configuration files and personal lists of a backup of another gateway → settings of the gateway (ADR-0034).

Only what the files say is carried over: the other gateway does not write a parameter that has its
default value, and a
default of the other gateway is no reason to change a setting here. Lists are added to ours, single
values replace ours.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from gw.i18n import N_
from gw.mail.dkim_sign import SELECTOR, imported
from gw.rules import userlists
from gw.settings.registry import SettingError, get_def
from gw.settings.validators import items as split_items
from gw.transfer.backup import Backup, parameters, sections, text
from gw.transfer.rules import Converted, Note

NO_GREYLIST = N_("The gateway does not do greylisting.")
NO_TLS_POLICY = N_("Only encrypt, verify and secure are carried over.")
NO_LMTP = N_("Delivery over LMTP is not supported.")
NOT_ACCEPTED = N_("The gateway does not accept this value.")
OWN_WAY = N_("Works in another way here, see the guide.")
BY_HAND = N_("Set it by hand: a wrong port stops mail.")
BAD_KEY = N_("It is not an RSA key of 1024 to 8192 bits without a password.")
AFTER_KEY = N_("Turn the signature on after a key is created here and its record is in DNS.")
ONE_LDAP = N_("Only one LDAP profile can be used, the first one that is on is taken.")
NO_SMARTHOST = N_("The other gateway has no smarthost: it delivers outgoing mail to the internet itself.")
AS_VERIFY = N_("secure becomes a check of the certificate against the name of the next server.")
NO_PATTERN = N_("Exceptions of the mail proxy: patterns are not carried over.")
OWN_RULES = N_("Own rules of SpamAssassin are not carried over.")
OWN_TEMPLATES = N_("Changed configuration templates are not carried over.")
WHOLE_USER = N_("A personal list entry: only an address, a domain or *.domain is possible here.")
NO_SITES = N_("It belongs to the blocklists of the other gateway, and none of them is carried over.")
NO_MX = N_("The other gateway hands mail to this host without an MX lookup, so it is written here.")

DKIM_KEY = N_("DKIM key")
SWITCH = {"1": "on", "0": "off"}


@dataclass
class Setting:
    section: str
    key: str
    value: str = ""  # a single value; for the blocklists: the threshold that goes with them
    rows: list[list[str]] | None = None  # or rows of a list (cells as in setting_forms.COLUMNS)
    replace: bool = False  # the rows take the place of ours
    note: Note | None = None


@dataclass
class Skipped:
    name: str  # msgid or a name from the file
    value: str
    reason: Note


@dataclass
class DkimKey:
    selector: str
    pem: str = field(repr=False)  # never shown, logged or written to the audit log
    bits: int


@dataclass
class Settings:
    settings: list[Setting] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    lists: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # welcome / block → (owner, entry)
    key: DkimKey | None = None

    def skip(self, name: str, value: str, reason: str) -> None:
        value = re.sub(r"://\S*@", "://", " ".join(value.split()))  # an address may hold a password
        self.skipped.append(Skipped(name, value[:200], (reason, {})))


def _megabytes(v: str) -> str:
    return str(max(1, math.ceil(int(v) / (1 << 20))))


def _kilobytes(v: str) -> str:
    return str(min(102400, max(64, math.ceil(int(v) / 1024))))


def _same(v: str) -> str:
    return v


def _switch(v: str) -> str:
    return SWITCH.get(v, v)


# (section of pmg.conf, key) → (section of the page, our setting, conversion)
DIRECT: dict[tuple[str, str], tuple[str, str, Callable[[str], str]]] = {
    ("mail", "maxsize"): ("smtp", "mail.message_size_limit_mb", _megabytes),
    ("mail", "conn_count_limit"): ("smtp", "smtp.conn_count_limit", _same),
    ("mail", "conn_rate_limit"): ("smtp", "smtp.conn_rate_limit", _same),
    ("mail", "message_rate_limit"): ("smtp", "smtp.message_rate_limit", _same),
    ("mail", "banner"): ("smtp", "smtp.banner", _same),
    ("mail", "helotests"): ("smtp", "smtp.helo_checks", _switch),
    ("mail", "rejectunknown"): ("smtp", "smtp.reject_unknown_client", _switch),
    ("mail", "rejectunknownsender"): ("smtp", "smtp.reject_unknown_sender_domain", _switch),
    ("mail", "smtputf8"): ("smtp", "smtp.smtputf8", _switch),
    ("mail", "max_smtpd_in"): ("smtp", "smtp.max_processes_in", _same),
    ("mail", "max_smtpd_out"): ("smtp", "smtp.max_processes_out", _same),
    ("mail", "tlsheader"): ("smtp", "tls.received_header", _switch),
    ("mail", "tlslog"): ("smtp", "tls.log", _switch),
    ("mail", "dwarning"): ("smtp", "queue.delay_warning_hours", _same),
    ("mail", "queue-lifetime"): ("smtp", "queue.lifetime_days", _same),
    ("mail", "ndr_on_block"): ("smtp", "rules.ndr_on_block", _switch),
    ("mail", "spf"): ("connect", "spf.check", _switch),
    ("spam", "maxspamsize"): ("spam", "spam.max_size_kb", _kilobytes),
    ("spamquar", "lifetime"): ("quarantine", "quarantine.retention_days", _same),
    ("spamquar", "mailfrom"): ("quarantine", "quarantine.report_from", _same),
    ("spamquar", "reportstyle"): ("quarantine", "quarantine.daily_report",
                                  lambda v: "off" if v == "none" else "on"),
    ("spamquar", "authmode"): ("quarantine", "quarantine.link_login",
                               lambda v: "off" if v == "ldap" else "on"),
    ("spamquar", "quarantinelink"): ("quarantine", "quarantine.link_request",
                                     lambda v: "off" if v == "0" else "on"),
    ("spamquar", "viewimages"): ("quarantine", "quarantine.view_images",
                                 lambda v: "off" if v == "0" else "on"),
    ("virusquar", "lifetime"): ("quarantine", "quarantine.virus_retention_days", _same),
    ("clamav", "archivemaxrec"): ("virus", "archive.max_depth", _same),
    ("clamav", "archivemaxfiles"): ("virus", "archive.max_files", _same),
    ("admin", "email"): ("admin", "notify.admin_address", _same),
    ("admin", "dailyreport"): ("admin", "notify.daily_report", _switch),
    ("admin", "dkim_selector"): ("dkim", "dkim.selector", str.lower),
}
# parameters of the other gateway that are not carried over, as it shows them
OTHER: dict[tuple[str, str], tuple[str, str]] = {
    ("mail", "greylist"): (N_("Greylisting for IPv4"), NO_GREYLIST),
    ("mail", "greylist6"): (N_("Greylisting for IPv6"), NO_GREYLIST),
    ("mail", "greylistmask4"): (N_("Netmask for greylisting IPv4"), NO_GREYLIST),
    ("mail", "greylistmask6"): (N_("Netmask for greylisting IPv6"), NO_GREYLIST),
    ("mail", "ext_port"): (N_("External SMTP Port"), BY_HAND),
    ("mail", "int_port"): (N_("Internal SMTP Port"), BY_HAND),
    ("mail", "tls"): (N_("Enable TLS"), OWN_WAY),
    ("mail", "verifyreceivers"): (N_("Verify Receivers"), OWN_WAY),
    ("mail", "hide_received"): (N_("Hide Internal Hosts"), OWN_WAY),
    ("mail", "before_queue_filtering"): (N_("Before Queue Filtering"), OWN_WAY),
    ("mail", "max_filters"): (N_("Number of filter processes"), OWN_WAY),
    ("mail", "max_policy"): (N_("Number of policy processes"), OWN_WAY),
    ("mail", "filter-timeout"): (N_("Time limit of the filter"), OWN_WAY),
    ("mail", "accept-broken-mime"): (N_("Accept broken MIME"), OWN_WAY),
    ("spam", "use_bayes"): (N_("Use Bayesian filter"), OWN_WAY),
    ("spam", "use_awl"): (N_("Use auto-whitelists"), OWN_WAY),
    ("spam", "use_razor"): (N_("Use Razor2 checks"), OWN_WAY),
    ("spam", "rbl_checks"): (N_("Use RBL checks"), OWN_WAY),
    ("spam", "languages"): (N_("Languages of the spam check"), OWN_WAY),
    ("spam", "bounce_score"): (N_("Backscatter Score"), OWN_WAY),
    ("spam", "wl_bounce_relays"): (N_("Relays whose bounces are accepted"), OWN_WAY),
    ("spam", "clamav_heuristic_score"): (N_("Heuristic Score"), OWN_WAY),
    ("spam", "extract_text"): (N_("Extract Text from Attachments"), OWN_WAY),
    ("clamav", "archiveblockencrypted"): (N_("Block encrypted archives and documents"), OWN_WAY),
    ("clamav", "archivemaxsize"): (N_("Max file size"), OWN_WAY),
    ("clamav", "maxscansize"): (N_("Max scan size"), OWN_WAY),
    ("clamav", "maxcccount"): (N_("Max credit card numbers"), OWN_WAY),
    ("clamav", "dbmirror"): (N_("Database Mirror"), OWN_WAY),
    ("clamav", "clamav"): (N_("ClamAV antivirus"), OWN_WAY),
    ("admin", "clamav"): (N_("ClamAV antivirus"), OWN_WAY),
    ("admin", "dkim-use-domain"): (N_("Domain of the DKIM signature"), OWN_WAY),
    ("admin", "avast"): (N_("Avast antivirus"), OWN_WAY),
    ("admin", "custom_check"): (N_("Own check script"), OWN_WAY),
    ("admin", "http_proxy"): (N_("HTTP proxy"), OWN_WAY),
    ("spamquar", "hostname"): (N_("Host of the quarantine links"), OWN_WAY),
}
# handled below together with others, or without a meaning here
QUIET = {("mail", k) for k in ("relay", "relayport", "relayprotocol", "relaynomx", "smarthost",
                               "smarthostport", "dnsbl_sites", "dnsbl_threshold")}
QUIET |= {("admin", "dkim_sign"), ("admin", "dkim_sign_all_mail")}
OTHER_PARAMETER = N_("Another parameter")
# small things without a counterpart: named as in the file. The value of any other parameter is not shown, it
# may be a secret we know nothing about.
HARMLESS = {"statlifetime", "demo", "advfilter", "allowhrefs", "port", "protocol",
            "scriptedupdates", "log-headers"}


def convert(backup: Backup, rules: Converted) -> Settings:
    out = Settings()
    conf = parameters(backup)
    _parameters(conf, out)
    _route(conf.get("mail", {}), out)
    _domains(backup, out)
    _transport(backup.files.get("etc/pmg/transport", ""), out)
    _dnsbl(conf.get("mail", {}), rules, out)
    _scores(backup, out)
    _dkim(conf.get("admin", {}), backup, out)
    _ldap(backup.files.get("etc/pmg/ldap.conf", ""), out)
    _tls(backup, out)
    if backup.templates:
        out.skip(N_("Configuration templates"), ", ".join(sorted(backup.templates)), OWN_TEMPLATES)
    _personal(backup, out)
    return out


def _accepted(key: str, value: str) -> bool:
    try:
        get_def(key).coerce(value)
        return True
    except SettingError:
        return False


def _parameters(conf: dict[str, dict[str, str]], out: Settings) -> None:
    for section, values in conf.items():
        for key, value in values.items():
            if (section, key) in DIRECT:
                page, ours, change = DIRECT[section, key]
                try:
                    new = change(value)
                except ValueError:
                    new = ""
                if new != "" and _accepted(ours, new):
                    out.settings.append(Setting(page, ours, new))
                else:
                    out.skip(get_def(ours).label, value, NOT_ACCEPTED)
            elif (section, key) in OTHER:
                name, reason = OTHER[section, key]
                out.skip(name, "" if key == "http_proxy" else value, reason)
            elif (section, key) not in QUIET:
                shown = f"{key} {value}" if key in HARMLESS else key
                out.skip(OTHER_PARAMETER, f"{section}: {shown}", OWN_WAY)


def _hop(host: str, port: str, no_mx: bool) -> str:
    from gw.web.setting_forms import join_hop

    return join_hop(host, port or "25", not no_mx)


def _route(mail: dict[str, str], out: Settings) -> None:
    for host, port, no_mx, key in (("relay", "relayport", mail.get("relaynomx", "0") != "0",
                                    "mail.inbound_next_hop"),
                                   ("smarthost", "smarthostport", True, "mail.outbound_next_hop")):
        name = mail.get(host, "")
        if not name:
            continue
        hop = _hop(name, mail.get(port, ""), no_mx)
        if host == "relay" and mail.get("relayprotocol", "smtp") != "smtp":
            out.skip(get_def(key).label, hop, NO_LMTP)
        elif not _accepted(key, hop):
            out.skip(get_def(key).label, name, NOT_ACCEPTED)
        else:
            out.settings.append(Setting("path", key, hop, note=(NO_MX, {}) if host == "smarthost" else None))
    if mail.get("smarthost"):  # also when its value is not accepted: never past it
        out.settings.append(Setting("path", "mail.outbound_mode", "hop"))
    elif mail.get("relay"):  # a gateway at work
        out.settings.append(Setting("path", "mail.outbound_mode", "direct", note=(NO_SMARTHOST, {})))


def _entries(content: str) -> list[tuple[str, str]]:
    """(line, comment) of a list file: a comment stands on the lines above its entry."""
    out, comment = [], []
    for raw in content.splitlines():
        line = raw.strip()
        if line.startswith("#"):
            comment.append(line.lstrip("#").strip())
        elif line:
            out.append((line, " ".join(comment)))
            comment = []
    return out


def _list(out: Settings, section: str, key: str, rows: list[list[str]], replace: bool = False) -> None:
    """Rows our setting accepts, each checked alone: one odd entry does not cost the others."""
    from gw.web.setting_forms import join_rows

    good = []
    for row in rows:
        value = join_rows(key, [row])[0]
        if value and _accepted(key, value):
            good.append(row)
        else:
            out.skip(get_def(key).label, row[0], NOT_ACCEPTED)
    if good:
        out.settings.append(Setting(section, key, rows=good, replace=replace))


def _domains(backup: Backup, out: Settings) -> None:
    rows = [[line.split()[0].lower(), c] for line, c in _entries(backup.files.get("etc/pmg/domains", ""))]
    _list(out, "path", "mail.relay_domains", rows)
    nets = []
    for line in backup.files.get("etc/pmg/mynetworks", "").splitlines():
        net, _hash, comment = line.partition("#")
        if net.strip():
            nets.append([net.strip(), comment.strip().strip("*").strip()])
    _list(out, "path", "mail.trusted_networks", nets)


def _transport(content: str, out: Settings) -> None:
    rows = []
    label = get_def("mail.transports").label
    for line, comment in _entries(content):
        m = re.fullmatch(r"(\S+)\s+(lmtp:inet|smtp):(\S+):(\d+)", line)
        if not m or m[2] != "smtp":
            out.skip(label, line, NO_LMTP if m else NOT_ACCEPTED)
            continue
        bracketed = m[3].startswith("[")
        rows.append([m[1].lower(), m[3].strip("[]"), m[4], "" if bracketed else "1", comment])
    _list(out, "path", "mail.transports", rows)


def _tls(backup: Backup, out: Settings) -> None:
    """Both lists of the other gateway are one table here: a domain, what outgoing and what incoming "
    "mail needs."""
    need: dict[str, list[str]] = {}
    secure = False
    for line, comment in _entries(backup.files.get("etc/pmg/tls_policy", "")):
        domain, policy = (*line.split(None, 1), "")[:2]
        level = {"encrypt": "encrypt", "verify": "verify", "secure": "verify"}.get(policy.strip())
        secure = secure or policy.strip() == "secure"
        if level is None:
            out.skip(N_("TLS per domain"), line, NO_TLS_POLICY)
        else:
            need[domain.lower()] = [domain.lower(), level, "none", comment]
    for line, comment in _entries(backup.files.get("etc/pmg/tls_inbound_domains", "")):
        domain, action = (*line.split(None, 1), "")[:2]
        if action.strip() not in ("", "reject_plaintext_session"):
            out.skip(N_("TLS per domain"), line, NOT_ACCEPTED)
            continue
        need.setdefault(domain.lower(), [domain.lower(), "none", "none", comment])[2] = "encrypt"
    _list(out, "smtp", "tls.domains", list(need.values()))
    if secure and out.settings and out.settings[-1].key == "tls.domains":
        out.settings[-1].note = (AS_VERIFY, {})


def _dnsbl(mail: dict[str, str], rules: Converted, out: Settings) -> None:
    from gw.web.setting_forms import DNSBL, rows

    if mail.get("dnsbl_sites"):
        # the weights and the threshold belong together, so the list takes the place of ours
        sites = [[*r[:3], ""] for r in rows(DNSBL, mail["dnsbl_sites"])]
        _list(out, "connect", DNSBL, sites, replace=True)
    threshold = mail.get("dnsbl_threshold", "")
    # one row for both; 1 is the default of the other gateway
    if out.settings and out.settings[-1].key == DNSBL:
        if _accepted("dnsbl.threshold", threshold or "1"):
            out.settings[-1].value = threshold or "1"
        else:
            del out.settings[-1]
            out.skip(get_def(DNSBL).label, mail["dnsbl_sites"], NOT_ACCEPTED)
    elif threshold:
        out.skip(get_def("dnsbl.threshold").label, threshold, NO_SITES)
    if rules.skip_networks:
        _list(out, "connect", "dnsbl.skip_networks", [[n, ""] for n in rules.skip_networks])
    if rules.skip_senders:
        _list(out, "connect", "smtp.skip_senders", [[e, ""] for e in rules.skip_senders])
    for value in rules.skip_other:
        out.skip(N_("Mail proxy welcomelist"), value, NO_PATTERN)


def _scores(backup: Backup, out: Settings) -> None:
    from gw.web.setting_forms import SCORES

    rows = []
    for line, comment in _entries(backup.files.get("etc/mail/spamassassin/pmg-scores.cf", "")):
        m = re.fullmatch(r"score\s+(\S+)\s+(-?\d+(?:\.\d+)?)", line)
        if m:
            rows.append([m[1], f"{float(m[2]):.3f}".rstrip("0").rstrip("."), comment])
        else:
            out.skip(get_def(SCORES).label, line, NOT_ACCEPTED)
    _list(out, "spam", SCORES, rows)
    own = [line for line, _c in _entries(backup.files.get("etc/mail/spamassassin/custom.cf", ""))]
    if own:
        out.skip(N_("Lines of own SpamAssassin rules (custom.cf)"), str(len(own)), OWN_RULES)


def _dkim_key(selector: str, pem: bytes, out: Settings) -> None:
    if not pem or not SELECTOR.fullmatch(selector):
        return
    try:
        out.key = DkimKey(selector, *imported(pem))
    except ValueError:
        out.skip(DKIM_KEY, selector, BAD_KEY)


def _dkim(admin: dict[str, str], backup: Backup, out: Settings) -> None:
    _dkim_key(admin.get("dkim_selector", "").lower(), backup.dkim_key, out)
    content = backup.files.get("etc/pmg/dkim/domains", "")
    domains = [[line.split()[0].lower()] for line, _c in _entries(content)]
    if admin.get("dkim_sign_all_mail", "0") != "0":
        out.settings.append(Setting("dkim", "dkim.sign_all", "on"))
    elif domains:
        out.settings.append(Setting("dkim", "dkim.sign_all", "off"))
    _list(out, "dkim", "dkim.domains", domains)
    if admin.get("dkim_sign", "0") != "0" and out.key:
        out.settings.append(Setting("dkim", "dkim.sign", "on"))
    elif admin.get("dkim_sign", "0") != "0":
        out.skip(get_def("dkim.sign").label, "", AFTER_KEY)


def _ldap(content: str, out: Settings) -> None:
    profiles = [(name, v) for kind, name, v in sections(content) if kind == "ldap"]
    live = [(n, v) for n, v in profiles if v.get("disable", "0") == "0"]
    for name, _v in [p for p in profiles if p not in live[:1]]:
        out.skip(N_("LDAP profile"), name, ONE_LDAP)
    if not live:
        return
    v = live[0][1]
    port = f":{v['port']}" if v.get("port") else ""
    security = {"ldap": "none", "ldaps": "ldaps", "ldap+starttls": "starttls"}.get(v.get("mode", "ldap"), "")
    servers = " ".join(v[k] + port for k in ("server1", "server2") if v.get(k))
    for key, value in (("ad.servers", servers), ("ad.security", security),
                       ("ad.base_dn", v.get("basedn", "")), ("ad.bind_user", v.get("binddn", ""))):
        if not value:
            continue
        if _accepted(key, value):
            out.settings.append(Setting("ldap", key, value))
        else:
            out.skip(get_def(key).label, value, NOT_ACCEPTED)
    for key, name in (("filter", N_("LDAP filter")), ("mailattr", N_("LDAP mail attributes")),
                      ("accountattr", N_("LDAP account attributes")), ("groupbasedn", N_("LDAP group base")),
                      ("groupclass", N_("LDAP group classes"))):
        if v.get(key):
            out.skip(name, v[key], OWN_WAY)


def _entry(raw: str) -> str:
    """``*@example.org`` is the domain itself; other wildcards have no counterpart."""
    entry = raw.strip().lower()
    if "?" in entry:  # allowed in an address, but here it could be meant as "any character"
        raise userlists.ListError("wildcard")
    if entry.startswith("*@"):
        entry = entry[2:]
        if entry.startswith("*"):
            raise userlists.ListError("wildcard")
    return userlists.normalise(entry)


def _personal(backup: Backup, out: Settings) -> None:
    for row in backup.tables.get("userprefs", []):
        kind = {"WL": "welcome", "BL": "block"}.get(text(row.get("name")))
        owner = text(row.get("pmail")).strip().lower()
        if kind is None:
            continue
        for raw in split_items(text(row.get("data"))):
            try:
                if not re.fullmatch(r"[^@\s]+@[^@\s]+", owner) or len(owner) > 320:
                    raise userlists.ListError("owner")
                if len(raw) > 320:
                    raise userlists.ListError("length")
                out.lists.setdefault(kind, []).append((owner, _entry(raw)))
            except userlists.ListError:
                out.skip(N_("Personal list"), f"{owner}: {raw}", WHOLE_USER)
