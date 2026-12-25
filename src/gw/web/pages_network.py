"""Configuration → Network/Time (ADR-0029): time zone, DNS, interfaces, host name.

Edits gather in a draft and are shown as was → becomes; "Apply" hands them to the root service. The new
network is in force for three minutes; it stays only after "Keep", pressed in the console at the new address.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from gw import netapply, netconf, rootreq
from gw.i18n import N_, tr
from gw.netconf import NetError
from gw.settings import SettingsService
from gw.web.core import actor, back, fmt_time, form, need, render, web

router = APIRouter()
PATH = "/config/network"
DRAFT = "net-draft.json"
SLOW_ANSWER = 120  # seconds after which the page stops waiting for the root service

# refusals of the root service that reach the page as the text of its task
ROOT_REFUSALS = (
    N_("A change of the network already waits for confirmation."),
    N_("There is no change waiting for confirmation."),
    N_("Too late: the previous settings are already back."),
    N_("The address %(value)s is already used by another machine."),
    N_("There is nothing to apply."),
    netapply.BACK,
    N_("There is no such interface."),
    N_("NetworkManager does not answer: the network cannot be read or changed here."),
    N_("Only one interface may have a gateway: now %(names)s."),
    N_("Two interfaces have the same address."),
    N_("Set at least one DNS server: without DHCP there is nowhere to take it from."),
    N_("IPv6 is off: the DNS servers must have IPv4 addresses."),
)


def tabs(p) -> list[tuple[str, str, str]]:
    lang = p.language
    out = [("network", tr("Network/Time", lang), PATH),
           ("options", tr("Options", lang), "/config?tab=options"),
           ("backup", tr("Backup/Restore", lang), "/config/backup"),
           ("syslog", tr("Syslog/SIEM", lang), "/config/syslog")]
    if p.can("users"):
        out.append(("api", tr("API keys", lang), "/config/api"))
    if p.can("edit_config"):  # needed once, when the gateway takes the place of the other gateway: not in the menu
        out.append(("import", tr("Import from another gateway", lang), "/config/import"))
    return out


# --- the draft ---------------------------------------------------------------------------------------------
class Draft:
    """Edits not applied yet and the request being carried out, in the console's own folder."""

    def __init__(self, data_dir: str) -> None:
        self.path, self.data_dir = Path(data_dir) / DRAFT, data_dir
        try:
            got = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            got = {}
        got = got if isinstance(got, dict) else {}
        try:
            self.args = netconf.clean(got.get("args") or {})
        except NetError:
            self.args = {}
        self.rid = str(got.get("rid") or "")
        self.silent = [str(x) for x in got.get("silent") or []]

    def save(self) -> None:
        if not (self.args or self.rid):
            self.path.unlink(missing_ok=True)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{DRAFT}.new")
        tmp.write_text(json.dumps({"args": self.args, "rid": self.rid, "silent": self.silent}),
                       encoding="utf-8")
        os.replace(tmp, self.path)

    def took(self, res: dict[str, Any]) -> None:
        """The answer has been read: applied edits leave the draft, refused ones stay for correction."""
        if res["rc"] == 0 and res.get("kind") == "net-apply":
            self.args = {}
        self.rid = ""

    def answer(self) -> tuple[str, dict[str, Any] | None]:
        """("" | "wait" | "slow" | "done", result) of the request sent last."""
        if not self.rid:
            return "", None
        res = rootreq.result(self.data_dir, self.rid)
        if res is not None:
            return "done", res
        try:
            sent = datetime.strptime(self.rid[:14], "%Y%m%d%H%M%S").replace(tzinfo=UTC)
        except ValueError:
            return "slow", None
        return ("slow" if (datetime.now(UTC) - sent).total_seconds() > SLOW_ANSWER else "wait"), None


def refusal(text: str, lang: str) -> str:
    """The answer of the root service in the reader's language; a line of a command's error as it is."""
    return "\n".join(_refusal(line, lang) for line in text.strip().splitlines())


def _refusal(text: str, lang: str) -> str:
    for msg in ROOT_REFUSALS:
        names = re.findall(r"%\((\w+)\)s", msg)
        rx = re.sub(r"%\\\(\w+\\\)s", "(.+)", re.escape(msg))
        m = re.fullmatch(rx, text.strip())
        if m:
            return tr(msg, lang) % dict(zip(names, m.groups(), strict=True)) if names else tr(msg, lang)
    return text.strip()


def probe(server: str) -> bool:
    """Does a DNS server answer at all (any answer counts)."""
    import dns.exception
    import dns.message
    import dns.query

    try:
        dns.query.udp(dns.message.make_query(".", "NS"), server, timeout=2)
        return True
    except (dns.exception.DNSException, OSError, ValueError):
        return False


# --- the page ----------------------------------------------------------------------------------------------
def pending(net_dir: Path) -> dict[str, Any] | None:
    """The change that is not final yet, with the seconds left; ``ready``: it is in force and may be kept."""
    st = netconf.public_state(net_dir)
    if st.get("phase") not in ("applying", "pending", "returning"):
        return None
    try:
        left = (datetime.fromisoformat(st["deadline"]) - datetime.now(UTC)).total_seconds()
        return {"id": str(st["id"]), "ready": st["phase"] == "pending",
                "left": max(0, int(left)), "rows": st["rows"]}
    except (KeyError, TypeError, ValueError):
        return None


def _net_dir(request: Request) -> Path:
    return Path(web(request).extra.get("net_dir") or netconf.NET_DIR)


def _certificate_names(data_dir: str) -> str:
    from cryptography import x509

    try:
        cert = x509.load_pem_x509_certificate((Path(data_dir) / "tls" / "console.crt").read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        return ", ".join(str(getattr(n, "value", n)) for n in san)
    except (OSError, ValueError, x509.ExtensionNotFound):
        return ""


def depends(rows: list[dict[str, Any]], svc: SettingsService, data_dir: str, lang: str) -> list[str]:
    """What outside this page relies on the values being changed. The console does not change any of it."""
    out, what = [], {r["what"] for r in rows}
    if what & {"ipv4", "ipv6", "hostname"}:
        names = _certificate_names(data_dir)
        if names:
            out.append(tr("The certificate of the console is issued for %(names)s; for another name or "
                          "address the browser warns (Certificates).", lang) % {"names": names})
        url = svc.get("quarantine.public_url")
        if url:
            out.append(tr("Links in quarantine reports lead to %(url)s (Spam Detector → Quarantine).", lang)
                       % {"url": url})
    if what & {"ipv4", "ipv6"}:
        out.append(tr("Trusted networks: %(value)s (Mail Proxy → Networks).", lang)
                   % {"value": svc.get("mail.trusted_networks") or "—"})
        out.append(tr("The next mail gateway and the internal mail server: they accept mail from this "
                      "address and send outgoing mail to it.", lang))
        out.append(tr("Outside: MX and PTR records, SPF, port forwarding on the router.", lang))
    if "dns" in what:
        out.append(tr("Domain controllers and the next mail servers are found through these DNS servers. "
                      "While they do not answer, mail waits in the queue or the sender tries again.", lang))
    if what & {"dns", "hostname"}:
        out.append(tr("The mail services take the new values after \"Keep\".", lang))
    return out


def _new_address(args: dict[str, Any], state: dict[str, Any] | None, request: Request) -> str:
    """The console's address after the change, when it is known and differs."""
    main = (state or {}).get("dns") or {}
    v4 = args.get("ifaces", {}).get(main.get("uuid"), {}).get("v4")
    was = next((i["v4"] for i in (state or {"ifaces": []})["ifaces"] if i["uuid"] == main.get("uuid")), None)
    if not v4 or not v4["address"] or (was and was["address"] == v4["address"]):
        return ""
    port = f":{request.url.port}" if request.url.port else ""
    return f"{request.url.scheme}://{v4['address'].split('/')[0]}{port}{PATH}"


def _page(request: Request, p, error: str = "", opened: str = "", posted: dict[str, Any] | None = None,
          status: int = 200):
    w, lang = web(request), p.language
    draft = Draft(w.data_dir)
    phase, res = draft.answer()
    if phase == "done":  # seen now: a success empties the draft, a refusal leaves it for correction
        if res["rc"] != 0 and not error:
            error = refusal(res.get("output", ""), lang) or tr("The server task failed.", lang)
        draft.took(res)
        if p.can("edit_config"):
            draft.save()
    state, time = netconf.read(w.run), netconf.read_time(w.run)
    wait_for_keep = pending(_net_dir(request))
    rows, problem = [], ""
    if draft.args and state is not None:
        try:
            rows = netconf.plan(draft.args, state)
        except NetError as exc:
            problem = exc.text(lang)
            rows = _raw_rows(draft.args, state)
    editable = p.can("edit_config") and state is not None and not wait_for_keep and phase != "wait"
    with w.factory() as session:
        svc = SettingsService(session)
        needs = depends(rows, svc, w.data_dir, lang) if rows else []
    last = netconf.public_state(_net_dir(request))
    now = None
    if time["zone"]:
        try:
            now = fmt_time(datetime.now(UTC), ZoneInfo(time["zone"]), lang, True)
        except (KeyError, ValueError, OSError):
            now = None
    return render(
        request, "network.html", p, tr("Configuration", lang), status=status, tabs=tabs(p), tab="network",
        net=state, time=time, now=now, zones=netconf.zones(w.run) if editable else [],
        will={i["uuid"]: i for i in netconf.merged(draft.args, state)} if state else {},
        dns=draft.args.get("dns") or (state or {}).get("dns"),
        hostname=draft.args.get("hostname") or (state or {}).get("hostname", ""),
        family=lambda v: netconf.family_text(v, lang), changes=netconf.rows_text(rows, lang),
        problem=problem, needs=needs, silent=[s for s in draft.silent if s in
                                              (draft.args.get("dns") or {}).get("servers", [])],
        editable=editable, waiting=phase == "wait", slow=phase == "slow",
        new_address=_new_address(draft.args, state, request),
        last=last if last.get("phase") in ("kept", "returned") else None,
        last_at=_moment(last.get("at")), last_rows=netconf.rows_text(last.get("rows") or [], lang),
        error=error, opened=opened, posted=posted or {}, seconds=netconf.CONFIRM_SECONDS,
    )


def _moment(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def _raw_rows(args: dict[str, Any], state: dict[str, Any]) -> list[dict[str, Any]]:
    """The draft as rows even when it cannot be applied yet (say, two gateways): each part checked alone."""
    parts = [{"ifaces": {u: {k: v}}} for u, fam in args.get("ifaces", {}).items() for k, v in fam.items()]
    parts += [{k: args[k]} for k in ("dns", "hostname") if k in args]
    out = []
    for part in parts:
        try:
            out += netconf.plan(part, state)
        except NetError:
            continue
    return out


@router.get(PATH)
def network(request: Request):
    return _page(request, need(request, "view_config"))


@router.get(PATH + "/state")
def network_state(request: Request):
    """For the waiting page: is the root service done, does a change wait for "Keep"."""
    need(request, "view_config")
    now = pending(_net_dir(request))
    return JSONResponse({"wait": Draft(web(request).data_dir).answer()[0] == "wait",
                         "pending": now["id"] if now and now["ready"] else ""})


def _posted_family(data: dict[str, Any], key: str) -> dict[str, str]:
    return {k: str(data.get(f"{key}.{k}", "")) for k in ("method", "address", "gateway")}


def _edit(draft: Draft, data: dict[str, Any], state: dict[str, Any], svc: SettingsService,
          ask_dns: Callable[[str], bool]) -> None:
    """One window's OK: the checked value goes to the draft; what equals the present value leaves it."""
    what = data.get("action")
    if what == "iface":
        uuid = str(data.get("uuid", ""))
        now = next((i for i in state["ifaces"] if i["uuid"] == uuid and not i["why"]), None)
        if now is None:
            raise NetError(N_("There is no such interface."))
        fam: dict[str, Any] = {}
        for key, version in (("v4", 4), ("v6", 6)):
            posted = _posted_family(data, key)
            if posted["method"] == "other" and now[key]["method"] == "other":
                continue  # set outside the console: left as it is
            value = netconf.clean_family(posted, version)
            if value != now[key]:
                fam[key] = value
        ifaces = {k: v for k, v in draft.args.get("ifaces", {}).items() if k != uuid}
        if fam:
            ifaces[uuid] = fam
        draft.args = {**draft.args, "ifaces": ifaces}
        if not ifaces:
            del draft.args["ifaces"]
    elif what == "dns":
        if state["dns"] is None:
            raise NetError(N_("There is no such interface."))
        servers = [str(data.get(f"dns{n}", "")) for n in range(1, netconf.MAX_DNS + 1)]
        value = netconf.clean_dns({"servers": servers, "search": data.get("search")})
        draft.args.pop("dns", None)
        if value != {k: state["dns"][k] for k in ("search", "servers")}:
            draft.args["dns"] = value
            draft.silent = [s for s in value["servers"] if not ask_dns(s)]
    elif what == "hostname":
        name = netconf.clean_name(data.get("hostname"))
        if "." not in name and not svc.get("mail.hostname"):
            raise NetError(N_("Give the full name with the domain: the mail service introduces itself by it "
                              "(or set the host name in Mail Proxy → Options)."))
        draft.args.pop("hostname", None)
        if name != state["hostname"]:
            draft.args["hostname"] = name


@router.post(PATH)
async def network_post(request: Request):
    p = need(request, "edit_config")
    data = await form(request, p)
    return await run_in_threadpool(_post, request, p, data)


def _post(request: Request, p, data: dict[str, Any]):
    w, action = web(request), str(data.get("action", ""))
    draft = Draft(w.data_dir)
    if action in ("keep", "revert"):  # never blocked by anything else on the page
        now = pending(_net_dir(request))
        if action == "keep" and not (now and now["ready"] and now["id"] == data.get("id")):
            return back(PATH)  # not in force yet, or a page of another change
        draft.args = {}  # these edits are the change being decided
        draft.rid = rootreq.submit(w.data_dir, f"net-{action}", {"id": data.get("id")}, actor(p))
        draft.save()
        return back(PATH)
    phase, res = draft.answer()
    if phase == "done":
        if res["rc"] != 0:
            return _page(request, p)  # the refusal first; what was pressed is asked again on the fresh page
        draft.took(res)
    if phase == "wait" or pending(_net_dir(request)):
        return back(PATH)
    if action == "discard":
        rootreq.withdraw(w.data_dir, draft.rid)
        draft.args, draft.rid = {}, ""
        draft.save()
        return back(PATH)
    try:
        if action == "time":
            draft.rid = rootreq.submit(w.data_dir, "timezone", {"zone": data.get("zone")}, actor(p))
        else:
            state = netconf.read(w.run)
            if state is None:
                raise NetError(
                    N_("NetworkManager does not answer: the network cannot be read or changed here."))
            if action == "apply":
                netconf.plan(draft.args, state)
                draft.rid = rootreq.submit(w.data_dir, "net-apply", draft.args, actor(p))
            else:
                with w.factory() as session:
                    _edit(draft, data, state, SettingsService(session), w.extra.get("dns_probe") or probe)
                draft.rid = ""
    except NetError as exc:
        opened = f"iface-{data.get('uuid')}" if action == "iface" else action
        return _page(request, p, exc.text(p.language), opened, data, status=400)
    except rootreq.RequestError:
        return _page(request, p, tr("Choose a time zone from the list.", p.language), "time", data,
                     status=400)
    draft.save()
    return back(PATH)
