"""Root side of the network change (ADR-0029): apply, keep, return.

A change is in force at once but only for ``CONFIRM_SECONDS``. Three things bring the old network back, each
without the console: the checkpoint of NetworkManager (its own timer), a systemd timer that checks the result
and repairs what the checkpoint does not cover (host name, a profile file), and at boot a unit that puts the
saved profiles back before NetworkManager starts. ``pending.json`` exists exactly while a change waits.
"""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import os
import secrets
import socket
import subprocess
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from gw import netconf
from gw.i18n import N_
from gw.netconf import NMCLI, NetError

PENDING = "pending.json"
UNAUDITED = "unaudited.json"  # a return at boot, before the database was up
PROFILES = Path("/etc/NetworkManager/system-connections")
HOSTNAME_FILE = Path("/etc/hostname")
LOCK = Path("/run/mkmg-net.lock")
TIMER = "mkmg-net-settle"
RETRY_SECONDS = 30  # a return that did not succeed is tried again until it does
BACK = N_("The previous settings are back.")
NM = ("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager", "org.freedesktop.NetworkManager")

Audit = Callable[[str, str, Any, Any], None]  # actor, action, old, new


class Failed(Exception):
    """A system command refused; its text goes to the task."""


class Net:
    def __init__(self, mkmg: str, run: Callable[..., Any] = subprocess.run, audit: Audit | None = None,
                 net_dir: Path = netconf.NET_DIR, profiles: Path = PROFILES,
                 hostname_file: Path = HOSTNAME_FILE, lock: Path = LOCK) -> None:
        self.mkmg, self.run, self.audit = mkmg, run, audit or (lambda *_a: None)
        self.dir, self.profiles, self.hostname_file, self.lock_file = net_dir, profiles, hostname_file, lock

    # --- tools
    def _do(self, argv: list[str], timeout: int = 60) -> str:
        try:
            done = self.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Failed(f"{argv[0]}: {type(exc).__name__}") from exc
        if done.returncode != 0:
            text = (done.stderr or done.stdout or "").strip()
            raise Failed(text[:1000] or f"{argv[0]}: {done.returncode}")
        return done.stdout or ""

    @contextlib.contextmanager
    def _lock(self) -> Iterator[None]:
        try:
            import fcntl
        except ImportError:  # the developer's Windows
            yield
            return
        with open(self.lock_file, "w") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            yield

    def _write(self, path: Path, data: bytes, mode: int, group: bool = False) -> None:
        """Whole or not at all, on disk before anything else happens (a power cut is one of the cases)."""
        tmp = path.with_name(f".{path.name}.new")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if group and hasattr(os, "chown"):
            os.chown(tmp, -1, self.dir.stat().st_gid)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        self._sync_dir(path.parent)

    @staticmethod
    def _sync_dir(path: Path) -> None:
        if hasattr(os, "O_DIRECTORY"):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def _json(self, name: str, value: Any, mode: int, group: bool = False) -> None:
        self._write(self.dir / name, json.dumps(value, ensure_ascii=False).encode("utf-8"), mode, group)

    def _done(self) -> None:
        (self.dir / PENDING).unlink(missing_ok=True)
        self._sync_dir(self.dir)

    def pending(self) -> dict[str, Any] | None:
        """The waiting change; an unreadable file is an error, never "nothing to return"."""
        path = self.dir / PENDING
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    def _public(self, p: dict[str, Any], phase: str, reason: str = "") -> None:
        self._json(netconf.STATE, {"phase": phase, "reason": reason, "id": p["id"], "actor": p["actor"],
                                   "at": datetime.now(UTC).isoformat(), "deadline": p["deadline"],
                                   "rows": p["rows"]}, 0o640, group=True)

    def _nm(self, method: str, signature: str, *args: str) -> str:
        return self._do(["/usr/bin/busctl", "--json=short", "call", *NM, method, signature, *args])

    def _stop_timer(self) -> None:
        with contextlib.suppress(Failed):
            self._do(["/usr/bin/systemctl", "stop", f"{TIMER}.timer"])

    def _tell(self, actor: str, action: str, old: Any, new: Any) -> None:
        try:
            self.audit(actor, action, old, new)
        except Exception as exc:  # noqa: BLE001 — the network matters more than its audit line
            print(f"audit of {action} not written: {type(exc).__name__}")

    # --- apply
    def _taken(self, device: str, address: str) -> bool:
        """Another machine answers for this address (duplicate address detection, IPv4)."""
        try:
            done = self.run(["/usr/sbin/arping", "-D", "-q", "-c", "3", "-w", "4", "-I", device, address],
                            capture_output=True, text=True, timeout=20, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Failed(f"arping: {type(exc).__name__}") from exc
        if done.returncode not in (0, 1) or (done.stderr or "").strip():
            raise Failed(f"arping: {(done.stderr or '').strip()[:300] or done.returncode}")
        return done.returncode == 1

    def _saved(self, state: dict[str, Any], change: dict[str, list[str]]) -> list[dict[str, Any]]:
        out = self._do([NMCLI, "-e", "no", "-t", "-f", "UUID,FILENAME", "connection", "show"])
        files = dict(line.partition(":")[::2] for line in out.splitlines())
        conns = []
        for i in state["ifaces"]:
            if i["uuid"] not in change:
                continue
            if not i["path"].startswith("/org/freedesktop/NetworkManager/Devices/"):
                raise Failed("NetworkManager did not name the device")
            path = Path(files.get(i["uuid"], ""))
            conns.append({"uuid": i["uuid"], "device": i["device"], "path": i["path"], "file": path.name,
                          "content": base64.b64encode(path.read_bytes()).decode("ascii"),
                          "props": i["props"], "v4": i["v4"]})
        return conns

    def apply(self, args: dict[str, Any], actor: str) -> str:
        with self._lock():
            if self.pending() is not None:
                raise NetError(N_("A change of the network already waits for confirmation."))
            args = netconf.clean(args)
            state = netconf.read(self.run)
            if state is None:
                raise NetError(
                    N_("NetworkManager does not answer: the network cannot be read or changed here."))
            rows = netconf.plan(args, state)
            have = {str(ipaddress.ip_interface(a).ip) for i in state["ifaces"] for a in i["now"]}
            for r in rows:
                if r["what"] == "ipv4" and r["new"]["address"]:
                    ip = str(ipaddress.ip_interface(r["new"]["address"]).ip)
                    if ip not in have and self._taken(r["name"], ip):
                        raise NetError(N_("The address %(value)s is already used by another machine."),
                                       value=ip)
            change = {i["uuid"]: m for i in state["ifaces"]
                      if (m := netconf.modify_args(i["uuid"], args, state))}
            try:
                conns = self._saved(state, change)
            except OSError as exc:
                raise Failed(f"the profile cannot be saved: {type(exc).__name__}") from exc
            hostname = next((r["new"] for r in rows if r["what"] == "hostname"), None)
            wait = netconf.CONFIRM_SECONDS
            p = {"id": secrets.token_hex(8), "actor": actor, "rows": rows, "conns": conns, "checkpoint": "",
                 "deadline": (datetime.now(UTC) + timedelta(seconds=wait)).isoformat(),
                 "hostname": {"old": state["hostname"], "new": hostname} if hostname else None}
            # the timer first: whatever stops this process later, the change does not wait for ever
            self._stop_timer()
            self._do(["/usr/bin/systemd-run", "--quiet", "--collect", f"--unit={TIMER}",
                      f"--on-active={wait + 5}", f"--on-unit-inactive={RETRY_SECONDS}",
                      "--timer-property=AccuracySec=1s", self.mkmg, "net", "settle", "--id", p["id"]])
            self._json(PENDING, p, 0o600)
            try:
                self._public(p, "applying")  # known to the console before anything is touched
                if conns:  # no device would mean "all devices"
                    out = self._nm("CheckpointCreate", "aouu", str(len(conns)), *(c["path"] for c in conns),
                                   str(wait), "0")
                    p["checkpoint"] = str(json.loads(out)["data"][0])
                    self._json(PENDING, p, 0o600)
                for c in conns:
                    self._do([NMCLI, "connection", "modify", "uuid", c["uuid"], *change[c["uuid"]]])
                for c in conns:
                    self._bring_up(c)
                if hostname:
                    self._do(["/usr/bin/hostnamectl", "set-hostname", hostname])
                p["ready"] = True  # only now there is something to confirm
                self._json(PENDING, p, 0o600)
                self._public(p, "pending")
            except (Failed, OSError, ValueError, KeyError, IndexError) as exc:
                self._return(p, "failed")
                self._stop_timer()
                self._report_return(p, actor, "failed")
                raise Failed(f"{exc}\n{BACK}") from exc
            was, now = self._texts(p, "old"), self._texts(p, "new")
        self._tell(actor, "network.set", was, now)
        return "\n".join(now) + f"\nin force for {wait} s, waits for confirmation"

    def _bring_up(self, c: dict[str, Any]) -> None:
        """The changed profile in force; without dropping the link when NetworkManager can do so."""
        try:
            self._do([NMCLI, "device", "reapply", c["device"]])
        except Failed:
            self._do([NMCLI, "--wait", "45", "connection", "up", "uuid", c["uuid"]])

    # --- keep and return
    def keep(self, actor: str, change_id: str) -> tuple[str, bool]:
        """Confirm the change the administrator has seen in force, no other.

        Returns (text, the files of the mail services depend on what changed)."""
        with self._lock():
            p = self.pending()
            if p is None or not p.get("ready") or p["id"] != change_id:
                raise NetError(N_("There is no change waiting for confirmation."))
            late = False
            if p["checkpoint"]:
                try:
                    self._nm("CheckpointDestroy", "o", p["checkpoint"])
                except Failed:  # NetworkManager has already gone back
                    late = True
                    self._return(p, "timeout")
            if not late:
                self._public(p, "kept")
                self._done()
            self._stop_timer()
        if late:
            self._report_return(p, "root", "timeout")
            raise NetError(N_("Too late: the previous settings are already back."))
        self._tell(actor, "network.keep", None, self._texts(p, "new"))
        return "kept", any(r["what"] in ("dns", "hostname") for r in p["rows"])

    def revert(self, actor: str) -> str:
        with self._lock():
            p = self.pending()
            if p is None:
                raise NetError(N_("There is no change waiting for confirmation."))
            self._return(p, "manual")
            self._stop_timer()
        self._report_return(p, actor, "manual")
        return "the previous settings are back"

    def settle(self, change_id: str) -> str:
        """The timer: the time of this change is over (nothing to do when it was kept or returned)."""
        with self._lock():
            p = self.pending()
            if p is None or p["id"] != change_id:
                if p is None:
                    self._stop_timer()
                return "nothing waits"
            self._return(p, "timeout")
            self._stop_timer()
        self._report_return(p, "root", "timeout")
        return "not confirmed in time: the previous settings are back"

    @staticmethod
    def _texts(p: dict[str, Any], side: str) -> list[str]:
        return [f"{r['what']}: {r[side]}" for r in netconf.rows_text(p["rows"])]

    def _report_return(self, p: dict[str, Any], actor: str, reason: str) -> None:
        self._tell(actor, f"network.return.{reason}", self._texts(p, "new"), self._texts(p, "old"))

    def _return(self, p: dict[str, Any], reason: str) -> None:
        """The saved state in force again. Every step is tried; the change stays waiting if one fails."""
        errors = []
        if p["checkpoint"]:
            with contextlib.suppress(Failed):  # gone: its own timer was first
                self._nm("CheckpointRollback", "o", p["checkpoint"])
        for c in p["conns"]:
            try:
                if netconf.props(self.run, c["uuid"]) == c["props"] and self._address_back(c):
                    continue
                path = self.profiles / c["file"]
                self._write(path, base64.b64decode(c["content"]), 0o600)
                self._do([NMCLI, "connection", "load", str(path)])
                self._do([NMCLI, "--wait", "45", "connection", "up", "uuid", c["uuid"]])
            except (Failed, OSError) as exc:
                errors.append(str(exc))
        if p["hostname"]:
            try:
                self._do(["/usr/bin/hostnamectl", "set-hostname", p["hostname"]["old"]])
            except Failed as exc:
                errors.append(str(exc))
        if errors:  # pending.json stays: the timer and "Return now" try again, a reboot puts the files back
            if not p.get("told"):  # one line, not one for every try
                p["told"], p["ready"] = True, False  # half returned: nothing to confirm any more
                with contextlib.suppress(OSError):
                    self._json(PENDING, p, 0o600)
                    self._public(p, "returning")
                self._tell(p["actor"], "network.return.error", None, errors)
            raise Failed("the previous settings are not fully back: " + "; ".join(errors))
        self._public(p, "returned", reason)
        self._done()

    def _address_back(self, c: dict[str, Any]) -> bool:
        if c["v4"]["method"] != "static":
            return True
        state = netconf.read(self.run)
        now = next((i["now"] for i in (state or {"ifaces": []})["ifaces"] if i["uuid"] == c["uuid"]), [])
        return c["v4"]["address"] in now

    def boot(self) -> bool:
        """Before NetworkManager starts, after a reboot inside the waiting time: files only."""
        with self._lock():
            p = self.pending()
            if p is None:
                return False
            for c in p["conns"]:
                self._write(self.profiles / c["file"], base64.b64decode(c["content"]), 0o600)
            if p["hostname"]:
                self._write(self.hostname_file, (p["hostname"]["old"] + "\n").encode("ascii"), 0o644)
                if hasattr(socket, "sethostname"):
                    with contextlib.suppress(OSError):
                        socket.sethostname(p["hostname"]["old"])
                with contextlib.suppress(Failed):  # a new file: give it its own SELinux type
                    self._do(["/usr/sbin/restorecon", str(self.hostname_file)])
            self._json(UNAUDITED, p, 0o600)
            self._public(p, "returned", "reboot")
            self._done()
            return True

    def audit_boot(self) -> str:
        """The audit line of a return at boot, once the database answers."""
        path = self.dir / UNAUDITED
        with self._lock():  # both root services may come here at boot
            if not path.exists():
                return "nothing to record"
            p = json.loads(path.read_text(encoding="utf-8"))
            self.audit("root", "network.return.reboot", self._texts(p, "new"), self._texts(p, "old"))
            path.unlink()
        return "return at boot recorded"

    def timezone(self, zone: str, actor: str) -> str:
        old = netconf.read_time(self.run)["zone"]
        self._do(["/usr/bin/timedatectl", "set-timezone", zone])
        self._tell(actor, "time.zone", old, zone)
        return f"{old} -> {zone}"
