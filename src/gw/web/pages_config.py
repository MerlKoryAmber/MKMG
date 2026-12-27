"""Configuration: System options, Mail Proxy, Spam Detector, Virus Detector — tabs (ADR-0013 п. 2).

Every value is a registry setting (label, hint, unit, range, default). Saving a page that feeds Postfix or
SpamAssassin / ClamAV / Unbound also asks the root service to apply the files (``rootreq`` "apply").
"""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool

from gw import admin_mail, config, consoleport, netconf, rootreq
from gw.i18n import N_, tr
from gw.mail import dkim_sign, dnsbl_catalog, firewall, postfix, retention, sender_limit
from gw.rules.store import _audit
from gw.settings import REGISTRY, SettingError, SettingsService
from gw.settings.validators import INTERNAL_PORTS, items
from gw.web import labels, pages_kam, pages_letters, pages_model, pages_network, setting_forms
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()

PAGES: dict[str, tuple[str, list[tuple[str, str, list[str]]], bool]] = {
    # page: (title, [(tab, tab label, keys)], apply files after saving)
    "system": (
        "Configuration",
        [
            (
                "options",
                "Options",
                [
                    "ui.default_language",
                    "ui.default_theme",
                    "rules.timezone",
                    "notify.language",
                    "notify.admin_address",
                    "notify.mail_from",
                    "notify.daily_report",
                    "notify.report_hour",
                    "notify.disk_percent",
                    "check.timeout_seconds",
                    "tracking.subject",
                    "tracking.subject_days",
                    "tracking.message_days",
                    "tracking.action_days",
                    "queue.alert_deferred",
                    "web.session_idle_minutes",
                    "web.session_max_hours",
                    "web.login_max_failures",
                    "web.lockout_minutes",
                    "web.password_min_length",
                    "terminal.enabled",
                    "terminal.idle_minutes",
                ],
            )
        ],
        False,
    ),
    "mailproxy": (
        "Mail Proxy",
        [
            ("relaying", "Relaying", ["mail.inbound_next_hop", "mail.outbound_mode",
                                       "mail.outbound_next_hop"]),
            ("greeting", "Greeting and HELO", ["smtp.greeting_name_in", "smtp.banner",
                                               "smtp.greeting_name_out", "smtp.banner_out",
                                               "smtp.helo_name_in", "smtp.helo_name_out"]),
            ("domains", "Relay Domains", ["mail.relay_domains"]),
            ("ports", "Ports", ["mail.port_in", "mail.port_out", "learn.port", "learn.ham_port"]),
            (
                "options",
                "Options",
                [
                    "mail.hostname",
                    "mail.message_size_limit_mb",
                    "smtp.helo_checks",
                    "smtp.reject_unknown_client",
                    "smtp.reject_unknown_sender_domain",
                    "smtp.smtputf8",
                    "smtp.max_processes_in",
                    "smtp.max_processes_out",
                    "smtp.conn_count_limit",
                    "smtp.conn_rate_limit",
                    "smtp.message_rate_limit",
                    "queue.delay_warning_hours",
                    "queue.lifetime_days",
                    "filter.processes",
                    "filter.time_limit_seconds",
                    "mime.max_parts",
                    "mime.max_depth",
                    "rules.ndr_on_block",
                    "spf.check",
                    "spf.fail_action",
                    "dmarc.check",
                    "dmarc.timeout_seconds",
                    "dns.mode",
                ],
            ),
            ("networks", "Networks", ["mail.trusted_networks", "dnsbl.skip_networks", "smtp.skip_senders"]),
            ("senders", "Outgoing limits",
             ["out.sender_limit", "out.sender_limit_minutes", "out.sender_limit_action",
              "out.sender_limit_notice",
              "out.sender_limit_skip", "out.rate_limit_per_domain"]),
            ("dnsbl", "DNSBL",
             ["dnsbl.threshold", "dnsbl.mark_threshold", "dnsbl.timeout_seconds", "tracking.reject_days",
              "dnsbl.sites"]),
            ("tls", "TLS", ["tls.received_header", "tls.log", "tls.domains"]),
            ("transports", "Transports", ["mail.transports", "mail.delivery_hosts"]),
            ("dkim", "DKIM",
             ["dkim.sign", "dkim.selector", "dkim.sign_all", "dkim.domains", "dkim.key_bits"]),
        ],
        True,
    ),
    "spam": (
        "Spam Detector",
        [
            (
                "options",
                "Options",
                [
                    "checks.spam",
                    "spam.max_size_kb",
                    "spam.threshold_low",
                    "spam.threshold_mid",
                    "spam.threshold_high",
                ],
            ),
            ("scores", "Custom Scores", ["spam.custom_scores"]),
            ("kam", "KAM", ["kam.mode", "kam.timeout_seconds", "spamrules.auto_update"]),
            ("kamscores", "KAM Scores", []),
            ("model", "Model", ["model.shadow", "model.influence", "model.train_schedule", "model.min_labels",
                                "model.auto_apply", "model.auto_apply_max_fp_percent"]),
            ("learn", "Learning Ports", ["learn.enabled", "learn.port", "learn.ham_enabled", "learn.ham_port",
                                         "learn.networks"]),
            ("senders", "Learning Senders", ["learn.senders_per_day", "learn.senders"]),
            (
                "quarantine",
                "Quarantine",
                [
                    "quarantine.retention_days",
                    "quarantine.daily_report",
                    "quarantine.report_days",
                    "quarantine.report_times",
                    "quarantine.report_content",
                    "quarantine.public_url",
                    "quarantine.report_from",
                    "quarantine.link_login",
                    "quarantine.link_request",
                    "web.portal",
                    "quarantine.view_images",
                    "quarantine.preview_users",
                    "quarantine.preview_max_mb",
                ],
            ),
            ("letters", "Letters", []),
        ],
        True,
    ),
    "virus": (
        "Virus Detector",
        [
            ("options", "Options", ["checks.antivirus", "av.update_mirror", "rules.dangerous_extensions"]),
            ("archives", "Archives", ["archive.check", "archive.scan", "archive.max_files",
                                      "archive.max_depth", "archive.max_unpacked_mb",
                                      "archive.timeout_seconds"]),
            ("macros", "Macros", ["macros.check"]),
            ("quarantine", "Quarantine", ["quarantine.virus_retention_days"]),
        ],
        True,
    ),
}
AD_KEYS = [
    "ad.servers",
    "ad.security",
    "ad.base_dn",
    "ad.bind_user",
    "ad.sync_filter",
    "ad.timeout_seconds",
    "ad.sync_interval_minutes",
    "ad.max_list_age_hours",
    "ad.sync_max_drop_percent",
]
CHOICE_LABELS = {
    "off": "Off",
    "on": "On",
    "shadow": "Shadow (count and show only)",
    "en": "English",
    "ru": "Русский",
    "standard": "Standard",
    "forest": "Forest",
    "steampunk": "Steampunk",
    "itheme": "ITheme",
    "aurora": "Aurora",
    "lake": "Winter Lake",
    "xmas": "Christmas Tree",
    "recursive": "Own recursive resolver",
    "forward": "Forward to the system resolvers",
    "ldaps": "LDAPS (TLS)",
    "starttls": "StartTLS",
    "none": "None (plain LDAP)",
    "reject": "Reject",
    "tag": "Only mark (header)",
    "daily": "Daily",
    "delay": "Delay",
    "hop": "Through the next hop",
    "direct": "Directly to the internet",
    "block": "Block until an administrator unblocks",
    "always": "Always",
    "error": "Only when it failed",
    "never": "Never",
    "udp": "UDP",
    "tcp": "TCP",
    "tls": "TLS (encrypted)",
    "json": "JSON",
    "cef": "CEF",
    "newline": "A line break",
    "new": "New only",
    "unread": "All unread",
    "length": "Their length in front (octet counting)",
}
PATHS = {
    "system": "/config",
    "mailproxy": "/config/mailproxy",
    "spam": "/config/spam",
    "virus": "/config/virus",
}


PORT_KEYS = ("mail.port_in", "mail.port_out", "learn.port", "learn.ham_port")
SWITCHES = {"learn.port": "learn.enabled", "learn.ham_port": "learn.ham_enabled"}
PORT_TAKEN = "This port is already used by another service on the server."


def _listens(port: int) -> bool:
    """Somebody answers on this port of the server (asked without rights, so by a connection)."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def _taken_ports(w, svc: SettingsService, posted: dict[str, Any]) -> dict[str, SettingError]:
    """A changed port that something else on the server has: said here, not after the task has failed."""
    # what our Postfix has now, also when the last change was refused by root and never applied; a learning
    # port that is off may belong to somebody else
    ours = {svc.get(k) for k in PORT_KEYS if k not in SWITCHES or svc.get(SWITCHES[k]) == "on"}
    try:
        master = Path(w.extra.get("master_cf") or "/etc/postfix/master.cf").read_text(encoding="utf-8")
        ours = set(postfix.ports_of(master).values()) or ours
    except OSError:
        pass
    probe = w.extra.get("port_probe") or _listens
    st = consoleport.read_state(_net_dir(w))
    console = {_console_port(w), *((st["old"], st["new"]) if st.get("phase") == "pending" else ())}
    out = {}
    for k in PORT_KEYS:
        switch = SWITCHES.get(k)
        turned_on = switch in posted and posted[switch] == "on" and svc.get(switch) != "on"
        try:
            port = REGISTRY[k].coerce(posted.get(k, svc.get(k)))
        except SettingError:
            continue  # the registry refuses it when saving
        if (turned_on or port != svc.get(k)) and port not in ours and (port in console or probe(port)):
            out[k if k in posted else switch] = SettingError(f"{k}: port {port} is in use", PORT_TAKEN)
    return out


def _net_dir(w) -> Path:
    return Path(w.extra.get("net_dir") or netconf.NET_DIR)


def _console_port(w) -> int:
    return int(w.extra.get("console_port") or config.DEFAULT_CONSOLE_PORT)


def _other_links(w) -> str:
    """The address in the quarantine reports when it names another port than the console has."""
    with w.factory() as session:
        url = SettingsService(session).get("quarantine.public_url")
    try:
        port = urlsplit(url).port
    except ValueError:
        return ""
    return url if port not in (None, _console_port(w)) else ""


@router.post("/config/console-port")
async def console_port(request: Request):
    """Ask root to move the console; the answer is a page that leads to the new address (ADR-0032)."""
    p = need(request, "edit_config")
    data = await form(request, p)
    w = web(request)
    raw = str(data.get("port", "")).strip()
    port = int(raw) if raw.isdigit() and len(raw) < 6 else 0
    with w.factory() as session:
        svc = SettingsService(session)
        ours = {svc.get(k) for k in PORT_KEYS}
    problem = ""
    if not consoleport.MIN_PORT <= port <= 65535:
        problem = tr("A port from 1024 to 65535.", p.language)
    elif port == _console_port(w):
        problem = tr("The console already uses this port.", p.language)
    elif port in ours or port in INTERNAL_PORTS or (w.extra.get("port_probe") or _listens)(port):
        problem = tr(PORT_TAKEN, p.language)
    if problem:
        return _page(request, p, "mailproxy", "ports", status=400, problem=problem)
    rootreq.submit(w.data_dir, "port-apply", {"port": port}, actor(p))
    w.extra["port_kept"] = None  # the previous move is no news on the page of this one
    here = request.url.replace(path="/config/mailproxy", query="tab=ports")
    return render(request, "port_wait.html", p, tr("Port of the console", p.language), port=port,
                  target=str(here.replace(port=port)), old=str(here), seconds=consoleport.CONFIRM_SECONDS)


def field_view(
    svc: SettingsService, key: str, lang: str, posted: Any = None, error: str = ""
) -> dict[str, Any]:
    d = REGISTRY[key]
    value = svc.get(key) if posted is None else posted
    return setting_forms.decorate({
        "key": key,
        "label": tr(d.label, lang),
        "hint": tr(d.hint, lang),
        "value": value,
        "choices": [(c, tr(CHOICE_LABELS.get(c, c), lang)) for c in d.choices],
        "number": d.type in (int, float),
        "multiline": d.multiline,
        "step": "1" if d.type is int else "0.1",
        "min": d.min,
        "max": d.max,
        "unit": tr(d.unit, lang) if d.unit else "",
        "changed": not svc.is_default(key),
        "invalid": svc.stored_invalid(key),
        "error": error,
    }, key, value, lang)


def _page(
    request: Request,
    p,
    page: str,
    tab: str | None,
    posted: dict | None = None,
    errors: dict | None = None,
    status: int = 200,
    note: str = "",
    grid_error: str = "",
    grid_post: dict | None = None,
    days: int = 7,
    ask: dict | None = None,
    problem: str = "",
):
    title, tabs, _apply = PAGES[page]
    tab_keys = {t: (label, keys) for t, label, keys in tabs}
    tab = tab if tab in tab_keys else tabs[0][0]
    w = web(request)
    with w.factory() as session:
        svc = SettingsService(session)
        fields = [
            field_view(svc, k, p.language, (posted or {}).get(k),
                       labels.setting_error((errors or {}).get(k), p.language))
            for k in tab_keys[tab][1]
        ]
        domains = svc.get("mail.relay_domains")
        dkim = _dkim_view(svc) if (page, tab) == ("mailproxy", "dkim") else None
        model = pages_model.view(session, days) if (page, tab) == ("spam", "model") else None
        kam = pages_kam.view(session, days, w.data_dir) if (page, tab) == ("spam", "kam") else None
        scores = pages_kam.scores(svc, request.query_params) if (page, tab) == ("spam", "kamscores") else None
        catalog = _catalog(svc, p.language) if (page, tab) == ("mailproxy", "dnsbl") else None
        senders = sender_limit.rows(session) if (page, tab) == ("mailproxy", "senders") else None
        tls_notes = _tls_view(svc, p.language) if (page, tab) == ("mailproxy", "tls") else []
        if ((page, tab) == ("mailproxy", "relaying") and svc.get("mail.outbound_mode") == "direct"
                and postfix.is_lab()):
            tls_notes = [tr("This server is a lab with the test receiver: direct delivery does not work "
                            "here, mail goes through the next hop.", p.language)]
        forwarding = svc.get("dns.mode") == "forward"
        grid_keys = setting_forms.GRIDS.get((page, tab), [])
        grids = [
            setting_forms.grid_view(f["key"], f["label"], f["hint"], svc.get(f["key"]),
                                    svc.get(setting_forms.comments_key(f["key"])), p.language,
                                    f["error"] or (grid_error if mine else ""), grid_post if mine else None)
            for f in fields if f["key"] in grid_keys
            for mine in [bool(grid_post) and grid_post.get("__key") == f["key"]]
        ]
    if scores is not None:
        scores["error"] = grid_error
    base = PATHS[page]
    items = [(t, tr(label, p.language), f"{base}?tab={t}") for t, label, _k in tabs]
    if page == "system":  # Network/Time first
        items = pages_network.tabs(p)
    return render(
        request,
        "settings.html",
        p,
        tr(title, p.language),
        status=status,
        tabs=items,
        tab=tab,
        fields=fields,
        plain=[f for f in fields if f["key"] not in grid_keys],
        model=model,
        kam=kam,
        scores=scores,
        catalog=catalog,
        senders=senders,
        tls_notes=tls_notes,
        dns_forward=forwarding,
        editable=p.can("edit_config"),
        action=f"{base}?tab={tab}",
        page=page,
        note=note,
        ask=ask,
        domains=domains,
        console_port=_console_port(w) if (page, tab) == ("mailproxy", "ports") else None,
        firewall_ours=firewall.MANAGED.exists(),
        other_links=_other_links(w) if (page, tab) == ("mailproxy", "ports") else "",
        dkim=dkim,
        grids=grids,
        error=(tr("Nothing was saved: correct the marked fields.", p.language) if errors or grid_error
               else problem),
    )


def _catalog(svc: SettingsService, lang: str) -> list[dict[str, Any]]:
    """Known open lists not in the table yet; each one is added with the grid's own "add" request."""
    have = {r[0].lower() for r in setting_forms.rows(setting_forms.DNSBL, svc.get(setting_forms.DNSBL))}
    return [{"zone": k.zone, "codes": k.codes, "weight": k.weight, "note": tr(k.note, lang),
             "allow": k.weight < 0} for k in dnsbl_catalog.missing(have)]


def _shorter_term(session, posted: dict[str, str], data: dict, lang: str) -> dict[str, Any] | None:
    """A shorter term deletes records for good: say how many and ask (ADR-0026). The queue lifetime counts
    too: no record goes before two of them."""
    questions = {
        retention.MESSAGES: N_("Records of messages to be deleted at the next daily maintenance: %(num)d."),
        retention.ACTIONS: N_("Records of actions to be deleted at the next daily maintenance: %(num)d."),
    }
    for key in (*questions, "queue.lifetime_days"):
        if key not in posted:
            continue
        try:
            value = REGISTRY[key].coerce(posted[key])
        except SettingError:
            continue  # the registry refuses it when saving
        if data.get("confirmed") == str(value):
            continue
        text = []
        for records in ([key] if key in questions else questions):
            n = retention.count(session, records, **{"days" if key in questions else "lifetime": value})
            if n > retention.count(session, records):
                text.append(tr(questions[records], lang) % {"num": n})
        if text:
            return {"key": key, "value": value, "label": tr(REGISTRY[key].label, lang),
                    "text": " ".join(text)}
    return None


def _dkim_view(svc: SettingsService) -> dict:
    """The DNS records to publish for the current selector (the key is readable by the service group)."""
    selector = svc.get("dkim.selector")
    source = svc.get("mail.relay_domains") if svc.get("dkim.sign_all") == "on" else svc.get("dkim.domains")
    domains = [d for d in items(source or "")]
    try:
        record = dkim_sign.dns_record((dkim_sign.DKIM_DIR / f"{selector}.key").read_bytes())
    except (OSError, ValueError):
        record = ""
    return {"selector": selector, "record": record, "names": [f"{selector}._domainkey.{d}" for d in domains],
            "bits": svc.get("dkim.key_bits")}


def _tls_view(svc: SettingsService, lang: str) -> list[str]:
    """What the table does not do by itself (ADR-0044): how far the requirement for outgoing mail reaches."""
    ms = postfix.MailSettings.from_service(svc)
    out, common = [], []
    for domain, level in ms.tls_out:
        hop, inward = postfix.route_of(ms, domain)
        host, _port, mx = setting_forms.split_hop(hop)
        if not inward and not ms.outbound_direct:
            common.append(domain)
        if level == "verify" and not mx and setting_forms._is_ip(host):
            out.append(tr("%(domain)s: the next server is given by its address %(host)s, a certificate has a "
                          "name. This mail will wait in the queue: give the server by name.", lang)
                       % {"domain": domain, "host": host})
    if common:
        out.insert(0, tr("Outgoing mail to %(domains)s goes through the outbound next hop, so TLS "
                         "is required up to that server only. To require it up to the partner, add a route "
                         "for the domain under Transports: the same domain as the host, with Use MX.", lang)
                   % {"domains": ", ".join(common)})
    return out


@router.post("/config/mailproxy/unblock")
async def sender_unblock(request: Request):
    p = need(request, "edit_config")
    data = await form(request, p)
    with web(request).factory() as session:
        sender_limit.unblock(session, str(data.get("sender", "")), actor(p))
    return back("/config/mailproxy?tab=senders&ok=saved")


@router.post("/config/dkim/keygen")
async def dkim_keygen(request: Request):
    """Generate the key for the current selector (root task); an existing key is never replaced."""
    p = need(request, "edit_config")
    await form(request, p)
    w = web(request)
    with w.factory() as session:
        svc = SettingsService(session)
        selector, bits = svc.get("dkim.selector"), svc.get("dkim.key_bits")
    rootreq.submit(w.data_dir, "dkim-keygen", {"selector": selector, "bits": bits}, actor(p))
    return back("/config/mailproxy?tab=dkim&ok=requested")


@router.post("/config/report/send")
async def report_send(request: Request):
    """The daily report right now: the way to try the address (ADR-0027)."""
    p = need(request, "edit_config")
    await form(request, p)
    w = web(request)

    def work() -> str:
        with w.factory() as session:
            address = SettingsService(session).get("notify.admin_address")
            if not address:
                return tr("Set the administrator address first.", p.language)
            try:
                admin_mail.send_report(session, w.data_dir, w.run, w.sendmail,
                                       mailer=w.extra.get("sendmail_run"))
            except admin_mail.NotSent as exc:
                return tr("The report is not sent: %(error)s", p.language) % {"error": exc}
            _audit(session, actor(p), "report.send", address, None, None)
            session.commit()
            return ""

    problem = await run_in_threadpool(work)  # systemctl, postqueue and a network disk may be slow
    if problem:
        return _page(request, p, "system", "options", status=400, problem=problem)
    return back("/config?tab=options&ok=report")


def _route(page: str):
    async def get(request: Request, tab: str = "", days: int = 7):
        p = need(request, "view_config")
        if page == "system" and not tab:  # Configuration opens at its first tab
            return back(pages_network.PATH)
        if (page, tab) == ("spam", "letters"):  # a page of its own
            return back(pages_letters.PATH)
        return _page(request, p, page, tab, days=days)

    async def post(request: Request, tab: str = ""):
        p = need(request, "edit_config")
        data = await form(request, p)
        _title, tabs, apply = PAGES[page]
        keys = next((k for t, _l, k in tabs if t == tab), tabs[0][2])
        w = web(request)
        with w.factory() as session:
            svc = SettingsService(session)
            posted = setting_forms.collect(data, keys, svc.get)
            if not posted:  # a grid operation on an entry that no longer exists: nothing to do
                return back(f"{PATHS[page]}?tab={tab}")
            ask = _shorter_term(session, posted, data, p.language)
            if ask:
                return _page(request, p, page, tab, ask=ask)
            errors = _taken_ports(w, svc, posted) or svc.set_many(posted, actor(p))
        if errors:
            if "__op" in data:  # a grid entry: the reason above its grid, its window open again
                return _page(request, p, page, tab, None, None, status=400,
                             grid_error=labels.setting_error(next(iter(errors.values())), p.language),
                             grid_post=data)
            return _page(request, p, page, tab, posted, errors, status=400)
        if apply and keys:
            rootreq.submit(w.data_dir, "apply", {}, actor(p))
            return back(f"{PATHS[page]}?tab={tab}&ok=requested")
        return back(f"{PATHS[page]}?tab={tab}&ok=saved")

    router.add_api_route(PATHS[page], get, methods=["GET"])
    router.add_api_route(PATHS[page], post, methods=["POST"])


for _page_name in PAGES:
    _route(_page_name)
