"""The port of the console, changed from the console itself (ADR-0032). Root side.

The port lives in the bootstrap file (``MKMG_CONSOLE_PORT``), not in the database: the console and the
installer need it before the database. A wrong port locks the administrator out, so a new one is in force for
``CONFIRM_SECONDS`` only: a signed-in administrator who opens the console on it confirms it by that,
otherwise a timer (or the boot unit) puts the previous port back.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import secrets
import ssl
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from gw import config, netconf
from gw.i18n import N_
from gw.netapply import PENDING, Failed, Net
from gw.netconf import NetError
from gw.settings.validators import INTERNAL_PORTS

STATE = "console.json"
TIMER = "mkmg-console-port"
KEY = "MKMG_CONSOLE_PORT"
CONFIRM_SECONDS = 180
RETRY_SECONDS = 30
GIVE_UP = timedelta(minutes=10)  # after the deadline: the previous port stays set, no more restarts
MIN_PORT = 1024  # the console does not run as root
ENV_FILE = Path(config.ENV_FILE)


def current(env_file: Path = ENV_FILE) -> int:
    raw = config.read_env_file(str(env_file)).get(KEY, "")
    return int(raw) if raw.isdigit() else config.DEFAULT_CONSOLE_PORT


def read_state(net_dir: Path = netconf.NET_DIR) -> dict[str, Any]:
    """The last change of the port; {} when there was none or the file cannot be read."""
    try:
        got = json.loads((net_dir / STATE).read_text(encoding="utf-8"))
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def open_ports(env_file: Path = ENV_FILE, net_dir: Path = netconf.NET_DIR) -> list[int]:
    """Ports the firewall must keep open for the console: during the waiting time both."""
    st = read_state(net_dir)
    both = (st["old"], st["new"]) if st.get("phase") == "pending" else ()
    return list(dict.fromkeys([current(env_file), *both]))


def _host(env_file: Path = ENV_FILE) -> str:
    """Where to ask the console: the address it is bound to, loopback when it listens everywhere."""
    host = config.read_env_file(str(env_file)).get("MKMG_CONSOLE_HOST") or config.DEFAULT_CONSOLE_HOST
    return {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)  # noqa: S104 — compared, not bound


def alive(port: int, seconds: float = 40) -> bool:
    """The console answers over HTTPS on this port (its certificate is not the question here)."""
    host = _host()
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        conn = http.client.HTTPSConnection(host, port, timeout=5, context=ctx)
        try:
            conn.request("GET", "/health")
            if json.loads(conn.getresponse().read(4096)).get("component") == "console":
                return True
        except (OSError, ValueError, http.client.HTTPException, AttributeError):
            pass
        finally:
            conn.close()
        time.sleep(0.5)
    return False


class ConsolePort(Net):
    def __init__(self, *args: Any, env_file: Path = ENV_FILE, busy: Callable[[int], bool] | None = None,
                 alive: Callable[[int], bool] = alive, firewall: Callable[[list[int]], str] | None = None,
                 **kw: Any) -> None:
        super().__init__(*args, **kw)
        self.env_file, self.alive = env_file, alive
        self.busy, self.firewall = busy or _busy, firewall or _firewall

    def _state(self, st: dict[str, Any], phase: str, reason: str = "") -> None:
        self._json(STATE, {**st, "phase": phase, "reason": reason, "at": datetime.now(UTC).isoformat()},
                   0o640, group=True)

    def _set_env(self, port: int) -> None:
        lines = self.env_file.read_text(encoding="utf-8").splitlines()
        kept = [x for x in lines if not x.strip().startswith(f"{KEY}=")]
        text = "\n".join([*kept, f"{KEY}={port}"]) + "\n"
        self._write(self.env_file, text.encode("utf-8"), 0o640, group=True)

    def _restart(self, port: int) -> None:
        self._do(["/usr/bin/systemctl", "reset-failed", "mkmg-console"])
        self._do(["/usr/bin/systemctl", "restart", "mkmg-console"], timeout=120)
        if not self.alive(port):
            raise Failed(f"the console does not answer on port {port}")

    def _stop_port_timer(self) -> None:
        with contextlib.suppress(Failed):
            self._do(["/usr/bin/systemctl", "stop", f"{TIMER}.timer"])

    def _ports(self) -> None:
        note = self.firewall(open_ports(self.env_file, self.dir))
        if note:
            print(note)

    def _check(self, port: int) -> None:
        if not MIN_PORT <= port <= 65535 or port in INTERNAL_PORTS or self.busy(port):
            raise NetError(N_("This port is already used by another service on the server."))

    def apply_port(self, port: int, actor: str) -> str:
        with self._lock():
            old = current(self.env_file)
            if (self.dir / PENDING).exists() or read_state(self.dir).get("phase") == "pending":
                raise NetError(N_("Another change is waiting for confirmation."))
            if port == old:
                raise NetError(N_("The console already uses this port."))
            self._check(port)
            deadline = datetime.now(UTC) + timedelta(seconds=CONFIRM_SECONDS)
            st = {"id": secrets.token_hex(8), "old": old, "new": port, "actor": actor,
                  "deadline": deadline.isoformat()}
            self._stop_port_timer()
            # the way back first: whatever stops this process, the timer returns the port
            self._do(["/usr/bin/systemd-run", "--quiet", "--collect", f"--unit={TIMER}",
                      f"--on-active={CONFIRM_SECONDS + 5}", f"--on-unit-inactive={RETRY_SECONDS}",
                      "--timer-property=AccuracySec=1s",
                      self.mkmg, "console-port", "settle", "--id", st["id"]])
            self._state(st, "pending")
            try:
                self._ports()
                self._set_env(port)
                self._restart(port)
            except (Failed, OSError) as exc:
                if current(self.env_file) == port:
                    self._set_env(old)  # the new port does not work: no question of keeping it
                self._back(st, "failed")
                raise Failed(f"{exc}\nthe console is back on port {old}") from exc
            self._tell(actor, "console.port.set", old, port)
            return f"console: port {port}, waiting for the first sign-in there"

    def keep_port(self, change_id: str, actor: str) -> str:
        with self._lock():
            st = read_state(self.dir)
            if st.get("phase") != "pending" or st.get("id") != change_id:
                raise NetError(N_("There is no change waiting for confirmation."))
            self._state(st, "kept")
            self._stop_port_timer()
            self._ports()
            self._tell(actor, "console.port.keep", st["old"], st["new"])
            return f"console: port {st['new']} confirmed"

    def set_here(self, port: int) -> str:
        """At the server itself: nobody is locked out, so no waiting; ends a waiting change of the web too."""
        if port != current(self.env_file):
            self._check(port)  # before the waiting change loses its way back
        st = read_state(self.dir)
        if st.get("phase") == "pending":
            self.keep_port(st["id"], "cli")
        if port != current(self.env_file):
            self.apply_port(port, "cli")
            self.keep_port(read_state(self.dir)["id"], "cli")
        elif not self.alive(port):
            self._restart(port)
        return f"console: port {port}"

    def settle_port(self, change_id: str) -> str:
        with self._lock():
            st = read_state(self.dir)
            if st.get("phase") == "pending" and st.get("id") == change_id:
                if not self._back(st, "timeout"):
                    return (f"port {st['old']} is taken by another service now: "
                            f"the console stays on port {st['new']}")
                return f"nobody opened the console on port {st['new']}: port {st['old']} is back"
            if st.get("id") == change_id or st.get("phase") != "pending":
                self._stop_port_timer()
            return "nothing to return"

    def _back(self, st: dict[str, Any], reason: str) -> bool:
        """The state stays "pending" until the old port answers: the timer tries again, but not for ever.
        False: the old port is taken by somebody else, the new one, which works, stays."""
        if current(self.env_file) == st["new"] and self.busy(st["old"]):
            self._state(st, "kept", "busy")
            self._ports()
            self._tell("root", "console.port.keep.busy", st["old"], st["new"])
            self._stop_port_timer()
            return False
        self._set_env(st["old"])
        try:
            self._restart(st["old"])
        except Failed:
            if datetime.now(UTC) < datetime.fromisoformat(st["deadline"]) + GIVE_UP:
                raise
        self._state(st, "returned", reason)
        self._ports()
        self._tell("root", f"console.port.return.{reason}", st["new"], st["old"])
        self._stop_port_timer()
        return True

    def boot_port(self) -> bool:
        """Before the console starts: a change nobody confirmed does not survive a reboot."""
        with self._lock():
            st = read_state(self.dir)
            if st.get("phase") != "pending":
                return False
            self._set_env(st["old"])
            self._state({**st, "unaudited": True}, "returned", "reboot")
            return True

    def audit_boot_port(self) -> str:
        with self._lock():
            st = read_state(self.dir)
            if not st.pop("unaudited", False):
                return "nothing to record"
            self._tell("root", "console.port.return.reboot", st["new"], st["old"])
            self._json(STATE, st, 0o640, group=True)
            self._ports()
            return "return of the console port at boot recorded"


def _busy(port: int) -> bool:
    from gw.mail.firewall import port_busy

    return port_busy(port)


def _firewall(console: list[int]) -> str:
    from gw.mail import firewall, postfix

    master = Path("/etc/postfix/master.cf")
    mail = postfix.ports_of(master.read_text(encoding="utf-8")) if master.exists() else {}
    return firewall.sync_main_ports([mail.get("in", 25), mail.get("out", 26), *console])
