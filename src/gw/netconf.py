"""Network and time of the server (ADR-0029): reading the system, checking the fields, was / becomes.

The system itself is the source of truth (NetworkManager, hostnamectl, timedatectl); nothing is copied to
the database. This module changes nothing: the root side is ``gw.netapply``. Both the console and the root
service call the same ``clean`` and ``plan``, so a request cannot carry what the page would refuse.
"""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from gw.i18n import N_, tr

NET_DIR = Path("/etc/mkmg/net")  # root:mkmg 750: the console reads state.json, only root writes
STATE = "state.json"
CONFIRM_SECONDS = 180
NMCLI = "/usr/bin/nmcli"
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
ZONE = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9][A-Za-z0-9_+-]*){0,2}")
MAX_DNS = 3
MAX_SEARCH = 6
# connection properties read (and compared after a return)
PROPS = ("ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns", "ipv4.dns-search",
         "ipv4.ignore-auto-dns", "ipv6.method", "ipv6.addresses", "ipv6.gateway", "ipv6.dns",
         "ipv6.dns-search", "ipv6.ignore-auto-dns")
V4_IN = {"auto": "dhcp", "manual": "static"}
V6_IN = {"auto": "auto", "manual": "static", "disabled": "off"}


class NetError(ValueError):
    """A refusal; ``ui`` is the msgid, ``params`` its values (the console translates it)."""

    def __init__(self, ui: str, **params: Any) -> None:
        super().__init__(ui % params if params else ui)
        self.ui, self.params = ui, params

    def text(self, lang: str) -> str:
        out = tr(self.ui, lang)
        return out % self.params if self.params else out


# --- fields ------------------------------------------------------------------------------------------------
def _host_ok(ip: Any, net: Any) -> bool:
    if ip.is_multicast or ip.is_loopback or ip.is_unspecified or (ip.version == 4 and ip.is_reserved):
        return False
    edge = net.prefixlen < net.max_prefixlen - 1
    return not (edge and (ip == net.network_address or (ip.version == 4 and ip == net.broadcast_address)))


def clean_family(value: Any, version: int) -> dict[str, str]:
    """One address family of an interface: ``{"method", "address", "gateway"}``, normalized."""
    modes = ("dhcp", "static") if version == 4 else ("auto", "static", "off")
    if not isinstance(value, dict) or value.get("method") not in modes:
        raise NetError(N_("Choose how the interface gets its address."))
    if value["method"] != "static":
        return {"method": value["method"], "address": "", "gateway": ""}
    raw, gate = str(value.get("address") or "").strip(), str(value.get("gateway") or "").strip()
    iface_type = ipaddress.IPv4Interface if version == 4 else ipaddress.IPv6Interface
    ip_type = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    try:
        if not re.fullmatch(r"[0-9A-Fa-f.:]+/[0-9]{1,3}", raw):
            raise ValueError
        iface = iface_type(raw)
    except ValueError:
        raise NetError(N_("%(value)s: an address with its mask is expected, for example %(example)s."),
                       value=raw[:64] or "—",
                       example="10.0.0.5/24" if version == 4 else "2001:db8::5/64") from None
    low, high = (8, 31) if version == 4 else (16, 127)
    if not low <= iface.network.prefixlen <= high or not _host_ok(iface.ip, iface.network) \
            or iface.ip.is_link_local:
        raise NetError(N_("%(value)s cannot be the address of a server."), value=str(iface))
    if gate:
        try:
            if "%" in gate:
                raise ValueError
            gw = ip_type(gate)
        except ValueError:
            raise NetError(N_("%(value)s is not an address of a gateway."), value=gate[:64]) from None
        far = version == 6 and gw.is_link_local  # usual for IPv6: the router's own link address
        if gw == iface.ip or not (far or (gw in iface.network and _host_ok(gw, iface.network))):
            raise NetError(N_("The gateway %(gateway)s must be another address of the network %(network)s."),
                           gateway=str(gw), network=str(iface.network))
        gate = str(gw)
    return {"method": "static", "address": str(iface), "gateway": gate}


def clean_name(value: Any) -> str:
    name = str(value or "").strip().lower().rstrip(".")
    labels = name.split(".")
    if not name or len(name) > 64 or not all(LABEL.fullmatch(x) for x in labels) or labels[-1].isdigit() \
            or labels[0] == "localhost":
        raise NetError(
            N_("%(value)s is not a host name: letters, digits, dots and dashes, up to 64 characters."),
            value=str(value or "")[:64] or "—")
    return name


def clean_dns(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or not isinstance(value.get("servers"), list):
        raise NetError(N_("Up to three DNS servers can be set."))
    servers: list[str] = []
    for raw in value["servers"]:
        text = str(raw or "").strip()
        if not text:
            continue
        try:
            if "%" in text:
                raise ValueError
            ip = ipaddress.ip_address(text)
            if ip.is_multicast or ip.is_unspecified:
                raise ValueError
        except ValueError:
            raise NetError(N_("%(value)s is not the address of a DNS server."), value=text[:64]) from None
        if str(ip) not in servers:
            servers.append(str(ip))
    if len(servers) > MAX_DNS:
        raise NetError(N_("Up to three DNS servers can be set."))
    search = [x.rstrip(".") for x in re.split(r"[\s,;]+", str(value.get("search") or "").lower()) if x]
    for name in search:
        if len(name) > 253 or not all(LABEL.fullmatch(x) for x in name.split(".")):
            raise NetError(N_("%(value)s is not a domain name."), value=name[:64] or "—")
    if len(search) > MAX_SEARCH:
        raise NetError(N_("Too many search domains."))
    # NetworkManager uses the IPv4 servers first: the same order here, so was / becomes tells the truth
    servers.sort(key=lambda s: ":" in s)
    return {"search": " ".join(dict.fromkeys(search)), "servers": servers}


def clean(args: Any) -> dict[str, Any]:
    """A change with checked fields only: ``{"ifaces": {uuid: {"v4", "v6"}}, "dns", "hostname"}``."""
    if not isinstance(args, dict):
        raise NetError(N_("There is nothing to apply."))
    out: dict[str, Any] = {}
    ifaces = args.get("ifaces") or {}
    if not isinstance(ifaces, dict) or len(ifaces) > 16:
        raise NetError(N_("There is no such interface."))
    kept = {}
    for uuid, fam in ifaces.items():
        if not isinstance(uuid, str) or not UUID.fullmatch(uuid) or not isinstance(fam, dict):
            raise NetError(N_("There is no such interface."))
        one = {k: clean_family(fam[k], v) for k, v in (("v4", 4), ("v6", 6)) if fam.get(k)}
        if one:
            kept[uuid] = one
    if kept:
        out["ifaces"] = kept
    if args.get("dns") is not None:
        out["dns"] = clean_dns(args["dns"])
    if args.get("hostname") is not None:
        out["hostname"] = clean_name(args["hostname"])
    return out


# --- the system --------------------------------------------------------------------------------------------
def ask(run: Callable[..., Any], argv: list[str], timeout: int = 15) -> str | None:
    """Output of a read-only command, None when it could not be asked."""
    try:
        done = run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return (done.stdout or "") if done.returncode == 0 else None


def _list(text: str) -> list[str]:
    return [x for x in re.split(r"[\s,]+", text) if x]


def props(run: Callable[..., Any], uuid: str) -> dict[str, str] | None:
    """The address and DNS properties of a connection profile."""
    out = ask(run, [NMCLI, "-e", "no", "-t", "-f", ",".join(PROPS), "connection", "show", "uuid", uuid])
    if out is None:
        return None
    got = dict(line.partition(":")[::2] for line in out.splitlines() if ":" in line)
    return {k: got.get(k, "") for k in PROPS}


def _family(p: dict[str, str], fam: str, names: dict[str, str]) -> dict[str, str]:
    method = names.get(p[f"{fam}.method"], "other")
    static = method == "static"
    return {"method": method, "address": p[f"{fam}.addresses"] if static else "",
            "gateway": p[f"{fam}.gateway"] if static else ""}


def _devices(text: str) -> dict[str, dict[str, Any]]:
    lists = ("IP4.ADDRESS", "IP6.ADDRESS", "IP4.DNS", "IP6.DNS")
    out: dict[str, dict[str, Any]] = {}
    cur: dict[str, Any] = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        key = key.partition("[")[0]
        if key == "GENERAL.DEVICE":
            cur = out.setdefault(value, {k: [] for k in lists})
        elif key in lists and cur:
            cur[key] += [value] if value else []
        else:
            cur[key] = value
    return out


def read(run: Callable[..., Any]) -> dict[str, Any] | None:
    """Interfaces, DNS and the host name as they are now; None: NetworkManager does not answer."""
    dev = ask(run, [NMCLI, "-e", "no", "-t", "-f", "GENERAL,IP4,IP6", "device", "show"])
    cons = ask(run, [NMCLI, "-e", "no", "-t", "-f", "UUID,TYPE,DEVICE,NAME", "connection", "show",
                     "--active"])
    if dev is None or cons is None:
        return None
    devices, ifaces = _devices(dev), []
    for line in cons.splitlines():
        uuid, kind, device, name = (line.split(":", 3) + ["", "", ""])[:4]
        if kind == "loopback" or not UUID.fullmatch(uuid):
            continue
        d, p = devices.get(device, {}), props(run, uuid)
        if p is None:
            return None
        why = ""
        if kind != "802-3-ethernet":
            why = N_("Only shown: VLANs, bonds and bridges are not changed here.")
        elif len(_list(p["ipv4.addresses"])) > 1 or len(_list(p["ipv6.addresses"])) > 1:
            why = N_("Only shown: the interface has several addresses.")
        ifaces.append({
            "uuid": uuid, "name": name, "device": device, "mac": d.get("GENERAL.HWADDR", ""),
            "path": d.get("GENERAL.DBUS-PATH", ""), "why": why, "props": p,
            "v4": _family(p, "ipv4", V4_IN), "v6": _family(p, "ipv6", V6_IN),
            "now": [*d.get("IP4.ADDRESS", []),
                    *(a for a in d.get("IP6.ADDRESS", []) if not a.lower().startswith("fe80:"))],
            "gate": [g for g in (d.get("IP4.GATEWAY", ""), d.get("IP6.GATEWAY", "")) if g],
            "dns": [*d.get("IP4.DNS", []), *d.get("IP6.DNS", [])],
        })
    ifaces.sort(key=lambda i: i["device"])
    editable = [i for i in ifaces if not i["why"]]
    main = next((i for i in editable if i["gate"]), editable[0] if editable else None)
    dns = None
    if main:
        p = main["props"]
        search = _list(p["ipv4.dns-search"]) + _list(p["ipv6.dns-search"])
        dns = {"uuid": main["uuid"], "servers": [*_list(p["ipv4.dns"]), *_list(p["ipv6.dns"])],
               "search": " ".join(dict.fromkeys(search)), "now": main["dns"]}
    host = ask(run, ["/usr/bin/hostnamectl", "--static"])
    return {"ifaces": ifaces, "dns": dns, "hostname": (host or "").strip()}


def read_time(run: Callable[..., Any]) -> dict[str, Any]:
    out = ask(run, ["/usr/bin/timedatectl", "show"]) or ""
    got = dict(line.partition("=")[::2] for line in out.splitlines())
    return {"zone": got.get("Timezone", ""), "ntp": got.get("NTP") == "yes",
            "synced": got.get("NTPSynchronized") == "yes"}


def zones(run: Callable[..., Any]) -> list[str]:
    out = ask(run, ["/usr/bin/timedatectl", "list-timezones"]) or ""
    return [z for z in out.split() if ZONE.fullmatch(z)]


# --- was / becomes -----------------------------------------------------------------------------------------
def family_text(v: dict[str, str], lang: str = "en") -> str:
    if v["method"] == "static":
        gate = tr("gateway", lang) + " " + v["gateway"] if v["gateway"] else tr("no gateway", lang)
        return f"{v['address']}, {gate}"
    names = {"dhcp": "DHCP", "auto": tr("Automatic", lang), "off": tr("Off", lang)}
    return names.get(v["method"], tr("Set outside the console", lang))


def dns_text(v: dict[str, Any], lang: str = "en") -> str:
    out = ", ".join(v["servers"]) or tr("From DHCP", lang)
    return out + (f" ({v['search']})" if v["search"] else "")


def merged(args: dict[str, Any], state: dict[str, Any]) -> list[dict[str, Any]]:
    """Interfaces as they will be."""
    out = []
    for i in state["ifaces"]:
        new = args.get("ifaces", {}).get(i["uuid"], {})
        out.append({**i, "v4": new.get("v4", i["v4"]), "v6": new.get("v6", i["v6"])})
    return out


def plan(args: dict[str, Any], state: dict[str, Any]) -> list[dict[str, Any]]:
    """What really changes: rows ``{"what", "name", "old", "new"}``; NetError when it must not be done."""
    rows: list[dict[str, Any]] = []
    known = {i["uuid"]: i for i in state["ifaces"]}
    for uuid, fam in args.get("ifaces", {}).items():
        was = known.get(uuid)
        if was is None or was["why"]:
            raise NetError(N_("There is no such interface."))
        for key, what in (("v4", "ipv4"), ("v6", "ipv6")):
            if key in fam and fam[key] != was[key]:
                rows.append({"what": what, "name": was["device"], "old": was[key], "new": fam[key]})
    will, dns = merged(args, state), args.get("dns")
    if dns is not None:
        if state["dns"] is None:
            raise NetError(N_("There is no such interface."))
        old = {k: state["dns"][k] for k in ("search", "servers")}
        if dns != old:
            rows.append({"what": "dns", "name": "", "old": old, "new": dns})
    name = args.get("hostname")
    if name is not None and name != state["hostname"]:
        rows.append({"what": "hostname", "name": "", "old": state["hostname"], "new": name})
    if not rows:
        raise NetError(N_("There is nothing to apply."))
    for key in ("v4", "v6"):
        gates = [i["device"] for i in will if i[key]["gateway"]]
        if len(gates) > 1:
            raise NetError(N_("Only one interface may have a gateway: now %(names)s."),
                           names=", ".join(gates))
    ips = [str(ipaddress.ip_interface(i[k]["address"]).ip) for i in will if not i["why"]
           for k in ("v4", "v6") if i[k]["address"]]
    if len(ips) != len(set(ips)):
        raise NetError(N_("Two interfaces have the same address."))
    if state["dns"] is not None:
        servers = (dns or state["dns"])["servers"]
        main = next(i for i in will if i["uuid"] == state["dns"]["uuid"])
        if not servers and main["v4"]["method"] == "static" and main["v6"]["method"] in ("static", "off"):
            raise NetError(N_("Set at least one DNS server: without DHCP there is nowhere to take it from."))
        if main["v6"]["method"] == "off" and any(":" in s for s in servers):
            raise NetError(N_("IPv6 is off: the DNS servers must have IPv4 addresses."))
    return rows


def rows_text(rows: list[dict[str, Any]], lang: str = "en") -> list[dict[str, str]]:
    names = {"ipv4": "IPv4", "ipv6": "IPv6", "dns": "DNS", "hostname": tr("Host name", lang)}
    show: dict[str, Callable[..., str]] = {"dns": dns_text, "hostname": lambda v, _lang: v or "—"}
    return [{"what": names[r["what"]] + (f" ({r['name']})" if r["name"] else ""),
             "old": show.get(r["what"], family_text)(r["old"], lang),
             "new": show.get(r["what"], family_text)(r["new"], lang)} for r in rows]


def modify_args(uuid: str, args: dict[str, Any], state: dict[str, Any]) -> list[str]:
    """Property / value pairs for ``nmcli connection modify``; [] when this connection does not change."""
    fam = args.get("ifaces", {}).get(uuid, {})
    out: list[str] = []
    for key, name, methods in (("v4", "ipv4", {"dhcp": "auto", "static": "manual"}),
                               ("v6", "ipv6", {"auto": "auto", "static": "manual", "off": "disabled"})):
        v = fam.get(key)
        if not v:
            continue
        pairs = [(f"{name}.addresses", v["address"]), (f"{name}.gateway", v["gateway"])]
        # a gateway cannot stand without an address: set after it, cleared before it
        for prop, value in pairs if v["address"] else reversed(pairs):
            out += [prop, value]
        out += [f"{name}.method", methods[v["method"]]]
    dns = args.get("dns")
    if dns is not None and state["dns"] and state["dns"]["uuid"] == uuid:
        v6 = next(i for i in merged(args, state) if i["uuid"] == uuid)["v6"]["method"]
        four, six = ([s for s in dns["servers"] if (":" in s) == want] for want in (False, True))
        own = "yes" if dns["servers"] else "no"  # servers named here: those of DHCP are not mixed in
        search = dns["search"].replace(" ", ",")
        out += ["ipv4.dns", ",".join(four), "ipv4.dns-search", search, "ipv4.ignore-auto-dns", own]
        if v6 != "off":
            out += ["ipv6.dns", ",".join(six), "ipv6.dns-search", search if six else "",
                    "ipv6.ignore-auto-dns", own]
    if fam.get("v6", {}).get("method") == "off":  # nothing of IPv6 stays in a profile without it
        out += ["ipv6.dns", "", "ipv6.dns-search", "", "ipv6.ignore-auto-dns", "no"]
    return out


def public_state(net_dir: Path = NET_DIR) -> dict[str, Any]:
    """The last change as root wrote it for the console: phase pending / kept / returned; {} when none."""
    try:
        got = json.loads((Path(net_dir) / STATE).read_text(encoding="utf-8"))
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}
