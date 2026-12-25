"""Backups on the root side (ADR-0038): make, list, restore, and the exchange of files with the console.

The backup folder is readable by root only. The console (user ``mkmg``) sees ``backups.json`` and asks for
everything else through the root queue; a file it hands over or takes away lies encrypted in ``backup-io/``.
Root has no database login: the database part is done by ``mkmg backup db`` as the service user.
"""

from __future__ import annotations

import contextlib
import errno
import json
import re
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from gw import backup, rootreq
from gw.backup import BackupError

INDEX = "backups.json"
IO_DIR = "backup-io"
DAY = "backup-day"  # the day of the last scheduled backup
IO_KEEP = 3600  # seconds a file of the exchange may lie there
MAX_SECRET = 256 * 1024
LOCK = "/run/mkmg-backup.lock"


@contextlib.contextmanager
def lock() -> Iterator[None]:
    """One at a time: the timer, the queue of the console and the command line."""
    try:
        import fcntl
    except ImportError:  # the developer's Windows
        yield
        return
    with open(LOCK, "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield


class ApplyFailed(RuntimeError):
    """Everything is restored, but the services did not take the new configuration."""


class Service:
    """Commands as the service user (peer authentication)."""

    def __init__(self, run: Callable[..., Any] = subprocess.run, user: str = "mkmg") -> None:
        self.run, self.user = run, user
        self.mkmg = str(Path(sys.executable).with_name("mkmg"))

    def __call__(self, *args: str, stdin: str = "", timeout: int = 600) -> str:
        done = self.run(["/usr/sbin/runuser", "-u", self.user, "--", self.mkmg, *args], input=stdin,
                        capture_output=True, text=True, encoding="utf-8", cwd="/", check=False,
                        timeout=timeout)
        if done.returncode != 0:
            text = (done.stderr or "").strip()
            if done.returncode == 3:  # refused, with a text for the console
                last = text.rpartition("\n")[2]
                raise BackupError(last if last.startswith("{") else text[-600:])
            raise RuntimeError(f"mkmg {args[0]} {args[1]}: {text[-600:]}")
        return done.stdout

    def setting(self, key: str) -> Any:
        return json.loads(self("settings", "get", key, timeout=60))


class Backups:
    def __init__(self, data_dir: str, service: Service | None = None, etc: str = "/etc/mkmg",
                 ad_secret: str = "", now: Callable[[], datetime] = lambda: datetime.now(UTC),
                 run: Callable[..., Any] = subprocess.run) -> None:
        self.data_dir, self.service = Path(data_dir), service or Service()
        self.etc, self.now, self.run = Path(etc), now, run
        self.ad_secret = Path(ad_secret or self.etc / "ad.secret")
        self._root: Path | None = None

    @property
    def root(self) -> Path:
        if self._root is None:
            self._root = Path(self.service.setting("backup.dir"))
        return self._root

    @root.setter
    def root(self, value: Path) -> None:
        self._root = value

    # --- keys and certificates -----------------------------------------------------------------------------
    def _target(self, name: str) -> tuple[Path, str, int]:
        """(folder, file, mode) of a member of the backup; the owner is that of the folder."""
        if name == "ad.secret":
            return self.ad_secret.parent, self.ad_secret.name, 0o640
        if name == "mfa.secret":
            return self.etc, name, 0o640
        if name.startswith("dkim/"):
            return self.etc / "dkim", name.removeprefix("dkim/"), 0o640
        if name.startswith("smtp."):
            return self.etc / "tls", name, 0o644 if name.endswith(".crt") else 0o600
        return self.data_dir / "tls", name, 0o600  # console.crt, console.key

    def _read(self, name: str) -> bytes | None:
        folder, file, _mode = self._target(name)
        try:
            with rootreq.SafeDir(folder) as d:
                return d.read(file, MAX_SECRET)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise RuntimeError(f"{folder / file} is a link: put the file itself there") from exc
            raise

    def _put(self, name: str, data: bytes | None) -> None:
        folder, file, mode = self._target(name)
        with rootreq.SafeDir(folder) as d:
            if data is None:
                d.unlink(file)
            else:
                d.write(file, data, mode, owner=d.stat)

    def files(self) -> dict[str, bytes]:
        names = ["ad.secret", "mfa.secret", "smtp.crt", "smtp.key", "console.crt", "console.key"]
        dkim = self.etc / "dkim"
        names += [f"dkim/{p.name}" for p in sorted(dkim.glob("*.key"))] if dkim.is_dir() else []
        got = {n: self._read(n) for n in names if backup.MEMBER.match(f"files/{n}")}
        return {n: data for n, data in got.items() if data is not None}

    # --- making --------------------------------------------------------------------------------------------
    def make(self, keep_days: int | None = None) -> tuple[Path, list[str]]:
        """A new backup, read back and checked; then, with a term, the old ones go."""
        with lock():
            return self._make(keep_days)

    def _make(self, keep_days: int | None = None) -> tuple[Path, list[str]]:
        now = self.now()
        db = json.loads(self.service("backup", "db", "export"))
        data = backup.pack(db, self.files(), now)
        backup.unpack(data)
        path = backup.store(self.root, data, now)
        removed = backup.prune(self.root, keep_days, now, path) if keep_days else []
        return path, removed

    def index(self) -> int:
        """The list the console shows."""
        rows = backup.listing(self.root)
        self._write_state(INDEX, json.dumps({"dir": str(self.root), "backups": rows}))
        return len(rows)

    def _write_state(self, name: str, text: str) -> None:
        with rootreq.SafeDir(self.data_dir) as d:
            d.write(name, text.encode("utf-8"), 0o600, owner=d.stat)

    def due(self) -> bool:
        """Hourly timer: once a day from the chosen hour on. The day is marked before the work, so a failure
        is told once and not every hour."""
        if self.service.setting("backup.schedule") != "on":
            return False
        local = self.now().astimezone(ZoneInfo(self.service.setting("rules.timezone")))
        day = local.date() - timedelta(days=local.hour < self.service.setting("backup.hour"))
        try:
            with rootreq.SafeDir(self.data_dir) as d:
                last = date.fromisoformat(d.read(DAY, 64).decode("ascii").strip())
        except (OSError, ValueError):
            last = None
        if last is not None and day <= last <= local.date():  # a later one: the clock was wrong then
            return False
        self._write_state(DAY, day.isoformat() + "\n")
        return True

    # --- restoring -----------------------------------------------------------------------------------------
    def show(self, name: str) -> dict[str, Any]:
        """What a restore of each part would change, from a trial of the restore itself."""
        b = backup.unpack(backup.load(self.root, name))
        out: dict[str, Any] = {"name": name, "created_at": b.created_at, "version": b.version, "parts": {}}
        for part in ("rules", "config"):
            try:
                out["parts"][part] = json.loads(self._db("compare", b, [part], "root", name))
            except BackupError as exc:
                out["parts"][part] = {"error": str(exc)}
        out["files"] = sorted(n for n, data in b.files.items() if self._read(n) != data)
        return out

    def _db(self, what: str, b: backup.Backup, parts: list[str], actor: str, name: str) -> str:
        return self.service("backup", "db", what, "--part", *parts, "--actor", actor, "--name", name,
                            stdin=json.dumps(b.db, ensure_ascii=False))

    def restore(self, name: str, parts: list[str], actor: str) -> str:
        """All or nothing: our own backup first, then the keys, then the database in one transaction. When the
        database refuses, the keys come back."""
        with lock():
            return self._restore(name, parts, actor)

    def _restore(self, name: str, parts: list[str], actor: str) -> str:
        b = backup.unpack(backup.load(self.root, name))
        files = b.files if "config" in parts else {}
        _check_pairs(files)
        safety, _ = self._make()
        self.index()
        old = {n: self._read(n) for n in files}
        changed = [n for n, data in files.items() if old[n] != data]
        try:
            for n in changed:
                self._put(n, files[n])
            self._db("restore", b, parts, actor, name)
        except BaseException:
            for n in changed:
                self._put(n, old[n])
            raise
        text = f"restored: {name} ({', '.join(parts)}); the state before it: {safety.name}"
        if "config" in parts:
            self._apply(text, any(n.startswith("console.") for n in changed))
        return text

    def _apply(self, text: str, console: bool) -> None:
        for argv in ([self.service.mkmg, "postfix", "apply"], [self.service.mkmg, "checks", "apply"],
                     *([["/usr/bin/systemctl", "restart", "mkmg-console"]] if console else [])):
            try:
                done = self.run(argv, capture_output=True, text=True, cwd="/", check=False, timeout=600)
            except (OSError, subprocess.SubprocessError) as exc:
                raise ApplyFailed(f"{text}\nnot applied: {' '.join(argv[1:])}: {type(exc).__name__}") from exc
            if done.returncode != 0:
                raise ApplyFailed(f"{text}\nnot applied: {' '.join(argv[1:])}: "
                                  f"{((done.stdout or '') + (done.stderr or '')).strip()[-1500:]}")

    # --- files in and out ----------------------------------------------------------------------------------
    def _io(self) -> rootreq.SafeDir:
        """The folder belongs to the console: held by a descriptor before anything in it is looked at."""
        d = rootreq.SafeDir(self.data_dir / IO_DIR)
        for name in d.names():
            with contextlib.suppress(OSError):
                if time.time() - d.mtime(name) > IO_KEEP:
                    d.unlink(name)
        return d

    def give(self, name: str, token: str, password: str) -> str:
        data = backup.load(self.root, name)
        backup.unpack(data)
        with self._io() as d:
            d.write(f"{token}.out", backup.encrypt(data, password), 0o600, owner=d.stat)
        return f"encrypted for the download: {name}"

    def take(self, token: str, password: str) -> str:
        with self._io() as d:
            try:
                blob = d.read(f"{token}.in", backup.MAX_FILE)
            finally:
                d.unlink(f"{token}.in")
        data = backup.decrypt(blob, password)
        b = backup.unpack(data)
        with lock():
            path = backup.store(self.root, data, datetime.fromisoformat(b.created_at).astimezone(UTC))
            self.index()
        return path.name

    def delete(self, name: str) -> str:
        with lock():
            found = bool(backup.NAME.match(name)) and (self.root / name).is_file()
            if found:
                (self.root / name).unlink()
            self.index()
        if not found:
            raise BackupError(backup.MISSING)
        return f"deleted: {name}"


def _check_pairs(files: dict[str, bytes]) -> None:
    """A key that does not belong to its certificate would stop TLS: refuse before anything is written."""
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key

    form = (Encoding.DER, PublicFormat.SubjectPublicKeyInfo)

    for who in ("smtp", "console"):
        crt, key = files.get(f"{who}.crt"), files.get(f"{who}.key")
        if crt is None and key is None:
            continue
        try:
            same = (x509.load_pem_x509_certificate(crt).public_key().public_bytes(*form)
                    == load_pem_private_key(key, password=None).public_key().public_bytes(*form))
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise BackupError(backup.DAMAGED) from exc
        if not same:
            raise BackupError(backup.DAMAGED)


# --- requests of the console -------------------------------------------------------------------------------
TOKEN = re.compile(r"[0-9a-f]{32}")


def handlers(make: Callable[[], Backups]) -> dict[str, Any]:
    """Root requests: kind → function(args) → (exit code, text). Exit 3: the text is a msgid of the console;
    exit 4: restored, but not applied."""

    def guard(work: Callable[[Backups, dict[str, Any]], str]):
        def call(args: dict[str, Any]) -> tuple[int, str]:
            try:
                return 0, work(make(), args)
            except BackupError as exc:
                return 3, str(exc)
            except ApplyFailed as exc:
                return 4, str(exc)
            except Exception as exc:  # noqa: BLE001 — the console waits for an answer
                return 1, f"{type(exc).__name__}: {exc}"
        return call

    def index(b: Backups, _a: dict[str, Any]) -> str:
        return f"backups: {b.index()}"

    return {
        "backup-index": guard(index),
        "backup-show": guard(lambda b, a: json.dumps(b.show(a["name"]))),
        "backup-restore": guard(lambda b, a: b.restore(a["name"], a["parts"], a.get("actor") or "root")),
        "backup-give": guard(lambda b, a: b.give(a["name"], a["token"], a["password"])),
        "backup-take": guard(lambda b, a: b.take(a["token"], a["password"])),
        "backup-delete": guard(lambda b, a: b.delete(a["name"])),
    }


def check_args(kind: str, args: dict[str, Any]) -> dict[str, Any]:
    """Arguments of a backup request in their exact shape (rootreq.check)."""
    out: dict[str, Any] = {}
    if kind in ("backup-show", "backup-restore", "backup-give", "backup-delete"):
        if not isinstance(args.get("name"), str) or not backup.NAME.match(args["name"]):
            raise rootreq.RequestError(f"{kind}: bad name of a backup")
        out["name"] = args["name"]
    if kind in ("backup-give", "backup-take"):
        token, password = args.get("token"), args.get("password")
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise rootreq.RequestError(f"{kind}: bad token")
        if not isinstance(password, str) or not backup.MIN_PASSWORD <= len(password) <= 256:
            raise rootreq.RequestError(f"{kind}: bad password")
        out |= {"token": token, "password": password}
    if kind == "backup-restore":
        parts = args.get("parts")
        if not isinstance(parts, list) or not parts or not set(parts) <= {"rules", "config"}:
            raise rootreq.RequestError("backup-restore: parts are rules and config")
        out["parts"] = sorted(set(parts), reverse=True)
    return out
