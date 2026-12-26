"""Actions of the console that need root (ADR-0013 п. 9), without sudo.

The web service (user ``mkmg``) writes a request file into ``<data_dir>/requests/``; the path unit
``mkmg-root.path`` starts ``mkmg-root.service`` (root, oneshot), which runs ``mkmg root run-requests``.
Requests of the network (ADR-0029) go the same way through ``requests-net/`` and ``mkmg-net.path``.
Every request is checked here before anything runs: a known kind, arguments of the exact shape,
fixed commands (no shell). The result goes to ``<data_dir>/requests-done/<id>.json`` and ``audit``.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gw import netconf

QUEUE_ID = re.compile(r"^[0-9A-Za-z]{6,20}$")
OUR_SERVICES = (
    "postfix",
    "mkmg-policy",
    "mkmg-web",
    "mkmg-console",
    "mkmg-clamd",
    "mkmg-unbound",
    "spamassassin",
    "mkmg-spamd-kam",
    "mkmg-syslog",
)
KINDS = (
    "apply",
    "queue-flush",
    "queue-delete",
    "queue-hold",
    "queue-release",
    "queue-requeue",
    "restart",
    "ad-secret",
    "mfa-secret",
    "ad-sync",
    "certificate",
    "dkim-keygen",
    "dkim-import",
    "model-train",
    "model-apply",
    "model-revert",
    "spamrules-update",
    "spamrules-rollback",
    "net-apply",
    "net-keep",
    "net-revert",
    "net-audit",
    "timezone",
    "port-apply",
    "port-keep",
    "backup",
    "backup-index",
    "backup-show",
    "backup-restore",
    "backup-give",
    "backup-take",
    "backup-delete",
)
NET_KINDS = ("net-apply", "net-keep", "net-revert", "net-audit", "timezone", "port-apply", "port-keep")
MAX_SIZE = 256 * 1024
MAX_KEY = 16 * 1024
MAX_SHOW = 256 * 1024  # what a restore would change, read by the console only
SELECTOR = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
RUNNING = "request-running"  # in the data directory: the id of the request in work
REQ_ID = re.compile(r"^[0-9]{14}-[0-9a-f]{8}$")


class RequestError(ValueError):
    pass


def dirs(data_dir: str, net: bool = False) -> tuple[Path, Path]:
    """(requests, results). The network has its own queue and service: it must not wait for long tasks."""
    return Path(data_dir) / ("requests-net" if net else "requests"), Path(data_dir) / "requests-done"


def check(kind: str, args: dict[str, Any]) -> dict[str, Any]:
    """The arguments of a request, exactly as allowed for its kind (raises RequestError)."""
    if kind not in KINDS:
        raise RequestError(f"unknown request kind {kind!r}")
    if kind in ("queue-delete", "queue-hold", "queue-release", "queue-requeue"):
        ids = args.get("ids")
        if ids == "ALL" and kind in ("queue-delete", "queue-requeue"):
            return {"ids": "ALL"}
        if (
            not isinstance(ids, list)
            or not ids
            or len(ids) > 1000
            or not all(isinstance(i, str) and QUEUE_ID.match(i) for i in ids)
        ):
            raise RequestError("ids: a list of Postfix queue ids")
        return {"ids": ids}
    if kind == "restart":
        if args.get("service") not in OUR_SERVICES:
            raise RequestError(f"service must be one of {', '.join(OUR_SERVICES)}")
        return {"service": args["service"]}
    if kind == "spamrules-rollback":
        if args.get("channel") not in ("stock", "kam"):
            raise RequestError("channel must be stock or kam")
        return {"channel": args["channel"]}
    if kind == "ad-secret":
        pw = args.get("password")
        if not isinstance(pw, str) or not pw or len(pw) > 512 or any(c in pw for c in "\r\n\x00"):
            raise RequestError("password: one line of text")
        return {"password": pw}
    if kind == "mfa-secret":
        text = args.get("secret")
        if not isinstance(text, str) or not re.fullmatch(r"[!-~]{8,512}", text):  # goes into a header
            raise RequestError("secret: 8 to 512 letters, digits and signs, no spaces")
        return {"secret": text}
    if kind == "certificate":
        name = args.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[0-9a-f]{16}", name):
            raise RequestError("certificate: bad upload name")
        return {"name": name}
    if kind == "dkim-keygen":
        selector, bits = args.get("selector"), args.get("bits")
        if not isinstance(selector, str) or not SELECTOR.fullmatch(selector):
            raise RequestError("dkim-keygen: bad selector")
        if not isinstance(bits, int) or isinstance(bits, bool) or bits not in (1024, 2048, 4096):
            raise RequestError("dkim-keygen: key size must be 1024, 2048 or 4096")
        return {"selector": selector, "bits": bits}
    if kind == "dkim-import":  # the error never quotes the key
        selector, pem = args.get("selector"), args.get("pem")
        if not isinstance(selector, str) or not SELECTOR.fullmatch(selector):
            raise RequestError("dkim-import: bad selector")
        if not isinstance(pem, str) or not pem.isascii() or not 0 < len(pem) <= MAX_KEY:
            raise RequestError("dkim-import: a private key in PEM")
        return {"selector": selector, "pem": pem}
    if kind == "net-apply":
        try:
            return netconf.clean(args)
        except netconf.NetError as exc:
            raise RequestError(str(exc)) from exc
    if kind in ("net-keep", "port-keep"):
        if not isinstance(args.get("id"), str) or not re.fullmatch(r"[0-9a-f]{16}", args["id"]):
            raise RequestError(f"{kind}: the id of the change")
        return {"id": args["id"]}
    if kind == "port-apply":
        port = args.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port <= 65535:
            raise RequestError("port-apply: a port from 1024 to 65535")
        return {"port": port}
    if kind == "timezone":
        zone = args.get("zone")
        if not isinstance(zone, str) or len(zone) > 64 or not netconf.ZONE.fullmatch(zone):
            raise RequestError("timezone: a name such as Europe/Berlin")
        return {"zone": zone}
    if kind.startswith("backup-"):
        from gw import backup_root

        return backup_root.check_args(kind, args)
    return {}


def submit(data_dir: str, kind: str, args: dict[str, Any], actor: str) -> str:
    """Write a request (atomically); returns its id. Runs as the web service user."""
    args = check(kind, args)
    todo, _ = dirs(data_dir, kind in NET_KINDS)
    todo.mkdir(mode=0o700, parents=True, exist_ok=True)
    rid = f"{datetime.now(UTC):%Y%m%d%H%M%S}-{secrets.token_hex(4)}"
    tmp = todo / f".{rid}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"id": rid, "kind": kind, "args": args, "actor": actor[:320]}, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, todo / f"{rid}.json")
    return rid


def withdraw(data_dir: str, rid: str) -> None:
    """Take back a request nobody has started yet (one that is running goes on: ``running``)."""
    if REQ_ID.match(rid):
        for net in (False, True):
            (dirs(data_dir, net)[0] / f"{rid}.json").unlink(missing_ok=True)


def running(data_dir: str) -> str:
    """Id of the request root is working on now, "" when there is none."""
    try:
        return (Path(data_dir) / RUNNING).read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return ""


def result(data_dir: str, rid: str) -> dict[str, Any] | None:
    if not REQ_ID.match(rid):
        return None
    path = dirs(data_dir)[1] / f"{rid}.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def recent(data_dir: str, limit: int = 50) -> list[dict[str, Any]]:
    todo, done = dirs(data_dir)
    out = []
    for path in sorted(done.glob("*.json"), reverse=True)[:limit] if done.is_dir() else []:
        try:
            out.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    waiting = []
    for path in sorted((p for d in (todo, dirs(data_dir, True)[0]) for p in d.glob("*.json")),
                       key=lambda p: p.stem):
        row = {"id": path.stem, "state": "pending"}
        try:
            asked = json.loads(path.read_text(encoding="utf-8"))
            row |= {k: str(asked.get(k, "")) for k in ("kind", "actor")}  # never the arguments: passwords
        except (OSError, ValueError, AttributeError):  # taken by root meanwhile
            pass
        waiting.append(row)
    return waiting + out


# --- root side ---------------------------------------------------------------------------------------------
# The service user owns the directories root works in, so root never follows a path it could swap: each
# directory is opened once with O_NOFOLLOW, and files are opened relative to that descriptor (openat).
# Platforms without dir_fd (the developer's Windows) fall back to plain paths; production is Linux.
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_AT = os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY")


class SafeDir:
    """A directory held by a descriptor; files inside are opened without following links."""

    def __init__(self, path: Path) -> None:
        self.path = path
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode):
            raise RequestError(f"{path} is not a plain directory")
        self.fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW) if _AT else None
        self.stat = os.fstat(self.fd) if self.fd is not None else st

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self) -> SafeDir:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def names(self) -> list[str]:
        return sorted(os.listdir(self.fd if self.fd is not None else self.path))

    def open(self, name: str, flags: int, mode: int = 0o600) -> int:
        if "/" in name or "\\" in name or name in ("", ".", ".."):
            raise RequestError("bad file name")
        flags |= getattr(os, "O_BINARY", 0)  # Windows of a developer: no line ends of its own
        if self.fd is not None:
            return os.open(name, flags | NOFOLLOW, mode, dir_fd=self.fd)
        for _ in range(50):  # Windows only: a file that is being renamed cannot be opened for a moment
            try:
                return os.open(self.path / name, flags, mode)
            except PermissionError:
                time.sleep(0.02)
        return os.open(self.path / name, flags, mode)

    def read(self, name: str, limit: int) -> bytes:
        """A regular file of at most ``limit`` bytes, never through a link."""
        fd = self.open(name, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))  # a FIFO must not hold root
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                raise RequestError("not a regular file of a sane size")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                return fh.read(limit + 1)[:limit]
        finally:
            if fd >= 0:
                os.close(fd)

    def write(self, name: str, data: bytes, mode: int, owner: os.stat_result | None = None) -> None:
        """Write ``name`` atomically: a fresh temporary file (O_EXCL, no link), then rename inside the dir."""
        tmp = f".{name}.{os.getpid()}.new"
        self.unlink(tmp)
        fd = self.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            view = memoryview(data)
            while view:  # one call may write a part only
                view = view[os.write(fd, view):]
            if owner is not None and hasattr(os, "fchown"):
                os.fchown(fd, owner.st_uid, owner.st_gid)
        except OSError:
            self.unlink(tmp)
            raise
        finally:
            os.close(fd)
        if self.fd is not None:
            os.replace(tmp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        else:
            os.replace(self.path / tmp, self.path / name)

    def discard(self, name: str) -> None:
        """Out of the queue in any case: what cannot be deleted (a directory) gets a name nobody looks for."""
        try:
            self.unlink(name)
        except OSError:
            bad = f"{name}.{secrets.token_hex(4)}.bad"
            if self.fd is not None:
                os.rename(name, bad, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            else:
                os.rename(self.path / name, self.path / bad)

    def mtime(self, name: str) -> float:
        if self.fd is not None:
            return os.stat(name, dir_fd=self.fd, follow_symlinks=False).st_mtime
        return (self.path / name).lstat().st_mtime

    def unlink(self, name: str, sync: bool = False) -> None:
        try:
            if self.fd is not None:
                os.unlink(name, dir_fd=self.fd)
                if sync:
                    os.fsync(self.fd)
            else:
                (self.path / name).unlink()
        except FileNotFoundError:
            pass


def submit_root(data_dir: str, kind: str) -> None:
    """A request of root itself (at boot), written without following what the service user could plant."""
    rid = f"{datetime.now(UTC):%Y%m%d%H%M%S}-{secrets.token_hex(4)}"
    line = json.dumps({"id": rid, "kind": kind, "args": {}, "actor": "root"}).encode("utf-8")
    with SafeDir(dirs(data_dir, kind in NET_KINDS)[0]) as todo:
        todo.write(f"{rid}.json", line, 0o600, owner=todo.stat)


def _read_safely(d: SafeDir, name: str) -> dict[str, Any]:
    return json.loads(d.read(name, MAX_SIZE).decode("utf-8"))


def commands(kind: str, args: dict[str, Any], mkmg: str) -> list[list[str]]:
    """Fixed argv lists for a checked request."""
    ids = args.get("ids")
    if kind == "apply":
        return [[mkmg, "postfix", "apply"], [mkmg, "checks", "apply"]]
    if kind == "backup":
        return [[mkmg, "backup", "run"]]
    if kind == "queue-flush":
        return [["/usr/sbin/postqueue", "-f"]]
    if kind in ("queue-delete", "queue-hold", "queue-release", "queue-requeue"):
        flag = {"queue-delete": "-d", "queue-hold": "-h", "queue-release": "-H", "queue-requeue": "-r"}[kind]
        if ids == "ALL":
            return [["/usr/sbin/postsuper", flag, "ALL"]]
        return [["/usr/sbin/postsuper", flag, "-"]]  # ids on stdin
    if kind == "restart":
        return [["/usr/bin/systemctl", "restart", args["service"]]]
    if kind == "spamrules-update":
        return [[mkmg, "spamrules", "update"]]
    if kind == "spamrules-rollback":
        return [[mkmg, "spamrules", "rollback", "--channel", args["channel"]]]
    if kind == "ad-sync":
        return [[mkmg, "ad", "sync"]]
    if kind in ("model-train", "model-apply", "model-revert"):  # the model files belong to the filter's user
        verb = {"model-train": "candidate", "model-apply": "apply", "model-revert": "revert"}[kind]
        return [["/usr/sbin/runuser", "-u", "mkmg", "--", mkmg, "model", verb]]
    return []


def _mark(data_dir: str, rid: str) -> None:
    try:
        with SafeDir(Path(data_dir)) as d:
            d.write(RUNNING, rid.encode("ascii"), 0o600, owner=d.stat)
    except (OSError, RequestError) as exc:  # only a hint for the console
        print(f"{RUNNING}: {exc}", file=sys.stderr)


def run_all(
    data_dir: str,
    mkmg: str,
    run: Callable = subprocess.run,
    special: dict[str, Callable[[dict[str, Any]], tuple[int, str]]] | None = None,
    audit: Callable[[str, str, str, str], None] | None = None,
    net: bool = False,
) -> int:
    """Process every pending request of one queue once (root). Returns how many were processed."""
    todo_path, done_path = dirs(data_dir, net)
    if not todo_path.exists():
        return 0
    n = 0
    try:
        done_path.mkdir(mode=0o700, parents=True, exist_ok=True)
        todo, done = SafeDir(todo_path), SafeDir(done_path)
    except (OSError, RequestError) as exc:  # e.g. a link planted instead of the directory: refuse, say why
        print(f"request queue not processed: {exc}", file=sys.stderr)
        return 0
    with todo, done:
        for name in todo.names():
            if not name.endswith(".json"):
                continue
            rid = name[:-5]
            try:
                req = _read_safely(todo, name)
                if not REQ_ID.match(rid) or req.get("id") != rid:
                    raise RequestError("bad request id")
                kind = req.get("kind", "")
                args = check(kind, req.get("args") or {})
                if (kind in NET_KINDS) is not net:
                    raise RequestError("a request of the other queue")
                if net:  # at most once: a reboot in the middle must not carry it out again after the return
                    todo.unlink(name, sync=True)
                if not net:
                    _mark(data_dir, rid)
                if special and kind in special:
                    rc, text = special[kind]({**args, "actor": str(req.get("actor") or "")[:128]})
                else:
                    rc, text = 0, ""
                    for argv in commands(kind, args, mkmg):
                        stdin = "\n".join(args["ids"]) + "\n" if argv[-1] == "-" else None
                        proc = run(argv, input=stdin, capture_output=True, text=True,
                                   timeout=600, check=False)
                        text += (proc.stdout or "") + (proc.stderr or "")
                        rc = proc.returncode
                        if rc != 0:
                            break
                limit = MAX_SHOW if kind == "backup-show" else 4000
                outcome = {"id": rid, "kind": kind, "actor": req.get("actor", ""), "rc": rc,
                           "output": text[-limit:], "done_at": datetime.now(UTC).isoformat(), "state": "done"}
            except Exception as exc:  # noqa: BLE001 — a request that breaks must not stay and stop the queue
                outcome = {"id": rid, "kind": "?", "actor": "", "rc": 2, "output": str(exc)[:2000],
                           "done_at": datetime.now(UTC).isoformat(), "state": "rejected"}
            if REQ_ID.match(rid):  # the result file name comes from a checked id only
                try:
                    done.write(f"{rid}.json", json.dumps(outcome).encode("utf-8"), 0o640, owner=done.stat)
                except OSError as exc:  # a full disk: carrying the request out again would not help
                    print(f"{rid}: result not written: {exc}", file=sys.stderr)
            todo.discard(name)
            if not net:
                _mark(data_dir, "")
            if audit is not None:
                audit(outcome["actor"] or "root", f"root.{outcome['kind']}", rid, f"rc={outcome['rc']}")
            n += 1
        for old in [x for x in done.names() if x.endswith(".json")][:-500]:  # keep the last 500 results
            done.unlink(old)
    return n
