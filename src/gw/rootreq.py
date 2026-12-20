"""Actions of the console that need root (ADR-0013 п. 9), without sudo.

The web service (user ``mkmg``) writes a request file into ``<data_dir>/requests/``; the path unit
``mkmg-root.path`` starts ``mkmg-root.service`` (root, oneshot), which runs ``mkmg root run-requests``.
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
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

QUEUE_ID = re.compile(r"^[0-9A-Za-z]{6,20}$")
OUR_SERVICES = (
    "postfix",
    "mkmg-policy",
    "mkmg-web",
    "mkmg-console",
    "mkmg-clamd",
    "mkmg-unbound",
    "spamassassin",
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
    "ad-sync",
    "certificate",
)
MAX_SIZE = 256 * 1024
REQ_ID = re.compile(r"^[0-9]{14}-[0-9a-f]{8}$")


class RequestError(ValueError):
    pass


def dirs(data_dir: str) -> tuple[Path, Path]:
    return Path(data_dir) / "requests", Path(data_dir) / "requests-done"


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
    if kind == "ad-secret":
        pw = args.get("password")
        if not isinstance(pw, str) or not pw or len(pw) > 512 or any(c in pw for c in "\r\n\x00"):
            raise RequestError("password: one line of text")
        return {"password": pw}
    if kind == "certificate":
        name = args.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[0-9a-f]{16}", name):
            raise RequestError("certificate: bad upload name")
        return {"name": name}
    return {}


def submit(data_dir: str, kind: str, args: dict[str, Any], actor: str) -> str:
    """Write a request (atomically); returns its id. Runs as the web service user."""
    args = check(kind, args)
    todo, _ = dirs(data_dir)
    todo.mkdir(mode=0o700, parents=True, exist_ok=True)
    rid = f"{datetime.now(UTC):%Y%m%d%H%M%S}-{secrets.token_hex(4)}"
    tmp = todo / f".{rid}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"id": rid, "kind": kind, "args": args, "actor": actor[:320]}, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, todo / f"{rid}.json")
    return rid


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
    pending = sorted(p.stem for p in todo.glob("*.json")) if todo.is_dir() else []
    return [{"id": p, "state": "pending"} for p in pending] + out


# --- root side ---------------------------------------------------------------------------------------------
def _read_safely(path: Path) -> dict[str, Any]:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SIZE:
            raise RequestError("not a regular file of a sane size")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return json.load(fh)
    finally:
        if fd >= 0:
            os.close(fd)


def commands(kind: str, args: dict[str, Any], mkmg: str) -> list[list[str]]:
    """Fixed argv lists for a checked request."""
    ids = args.get("ids")
    if kind == "apply":
        return [[mkmg, "postfix", "apply"], [mkmg, "checks", "apply"]]
    if kind == "queue-flush":
        return [["/usr/sbin/postqueue", "-f"]]
    if kind in ("queue-delete", "queue-hold", "queue-release", "queue-requeue"):
        flag = {"queue-delete": "-d", "queue-hold": "-h", "queue-release": "-H", "queue-requeue": "-r"}[kind]
        if ids == "ALL":
            return [["/usr/sbin/postsuper", flag, "ALL"]]
        return [["/usr/sbin/postsuper", flag, "-"]]  # ids on stdin
    if kind == "restart":
        return [["/usr/bin/systemctl", "restart", args["service"]]]
    if kind == "ad-sync":
        return [[mkmg, "ad", "sync"]]
    return []


def run_all(
    data_dir: str,
    mkmg: str,
    run: Callable = subprocess.run,
    special: dict[str, Callable[[dict[str, Any]], tuple[int, str]]] | None = None,
    audit: Callable[[str, str, str, str], None] | None = None,
) -> int:
    """Process every pending request once (root). Returns how many were processed."""
    todo, done = dirs(data_dir)
    done.mkdir(mode=0o700, parents=True, exist_ok=True)
    for d in (todo, done):  # the service user owns these: never follow a link it could plant
        st = os.lstat(d) if d.exists() else None
        if st is not None and not stat.S_ISDIR(st.st_mode):
            raise RequestError(f"{d} is not a plain directory")
    owner = os.lstat(done)
    n = 0
    for path in sorted(todo.glob("*.json")):
        rid = path.stem
        try:
            req = _read_safely(path)
            if not REQ_ID.match(rid) or req.get("id") != rid:
                raise RequestError("bad request id")
            kind = req.get("kind", "")
            args = check(kind, req.get("args") or {})
            if special and kind in special:
                rc, text = special[kind](args)
            else:
                rc, text = 0, ""
                for argv in commands(kind, args, mkmg):
                    stdin = "\n".join(args["ids"]) + "\n" if argv[-1] == "-" else None
                    proc = run(argv, input=stdin, capture_output=True, text=True, timeout=600, check=False)
                    text += (proc.stdout or "") + (proc.stderr or "")
                    rc = proc.returncode
                    if rc != 0:
                        break
            outcome = {
                "id": rid,
                "kind": kind,
                "actor": req.get("actor", ""),
                "rc": rc,
                "output": text[-4000:],
                "done_at": datetime.now(UTC).isoformat(),
                "state": "done",
            }
        except (RequestError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
            outcome = {
                "id": rid,
                "kind": "?",
                "actor": "",
                "rc": 2,
                "output": str(exc)[:2000],
                "done_at": datetime.now(UTC).isoformat(),
                "state": "rejected",
            }
        out_path = done / f"{rid}.json"
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(outcome, fh)
        if hasattr(os, "chown"):
            os.chown(out_path, owner.st_uid, owner.st_gid)  # the web service reads results
        path.unlink(missing_ok=True)
        if audit is not None:
            audit(outcome["actor"] or "root", f"root.{outcome['kind']}", rid, f"rc={outcome['rc']}")
        n += 1
    for old in sorted(done.glob("*.json"))[:-500]:  # keep the last 500 results
        old.unlink(missing_ok=True)
    return n
