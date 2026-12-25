"""Backups of the settings and rules (ADR-0038; before it ADR-0016 п. 5): the format, the folder, encryption.

As in the other gateway a backup has the configuration and the rule database, never mail: the quarantine, the journal and
the statistics are covered by the backup of the virtual machine. One file ``mkmg-<UTC time>.tgz``:

    MANIFEST.json   format, version of the gateway, time, sha256 of every other member
    db.json         rules, objects, personal lists, settings, console accounts (gw.backup_db)
    files/...       AD password, DKIM keys, certificates of SMTP and of the console with their keys

The folder is readable by root only. A downloaded file is encrypted with a password (``encrypt``).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from gw import __version__
from gw.i18n import N_

FORMAT = 1
NAME = re.compile(r"^mkmg-\d{8}-\d{6}\.tgz\Z")
OLD_NAME = re.compile(r"^mkmg-\d{8}-\d{6}\Z")  # folders of the releases before ADR-0038: only pruned
MEMBER = re.compile(r"^(?:db\.json|files/(?:(?:ad|mfa)\.secret|(?:smtp|console)\.(?:crt|key)"
                    r"|dkim/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.key))\Z")
MAX_FILE = 32 << 20  # of the packed file
MAX_UNPACKED = 128 << 20
MAX_MEMBERS = 500

MAGIC = b"MKMGBACKUP1\n"
MIN_PASSWORD = 8
_SCRYPT = {"n": 2**15, "r": 8, "p": 1}

NOT_OURS = N_("This is not a backup of the gateway.")
DAMAGED = N_("The backup is damaged.")
NEWER = N_("The backup was made by a newer version of the gateway: update the gateway first.")
WRONG_PASSWORD = N_("The password does not fit, or the file is damaged.")
TOO_LARGE = N_("The file is too large for a backup of the gateway.")
MISSING = N_("There is no such backup any more.")
FOREIGN = N_("The backup folder is open to other users and has files of others: choose a folder of its own.")


class BackupError(ValueError):
    """The text is a msgid of the console."""


@dataclass
class Backup:
    created_at: str
    version: str
    db: dict[str, Any]
    files: dict[str, bytes] = field(default_factory=dict)  # "ad.secret", "dkim/<selector>.key", ...


# --- the file ----------------------------------------------------------------------------------------------
def pack(db: dict[str, Any], files: dict[str, bytes], now: datetime) -> bytes:
    members = {"db.json": json.dumps(db, ensure_ascii=False).encode("utf-8"),
               **{f"files/{n}": data for n, data in sorted(files.items())}}
    manifest = {"format": FORMAT, "version": __version__, "created_at": now.isoformat(timespec="seconds"),
                "sha256": {n: hashlib.sha256(data).hexdigest() for n, data in members.items()}}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tar:
        for name, data in {"MANIFEST.json": json.dumps(manifest, indent=1).encode(), **members}.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o600, int(now.timestamp())
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _members(data: bytes) -> dict[str, bytes]:
    if len(data) > MAX_FILE:
        raise BackupError(TOO_LARGE)
    try:  # unpacked in memory up to a limit, never to the disk
        z = zlib.decompressobj(wbits=31)
        plain = z.decompress(data, MAX_UNPACKED + 1)
        if len(plain) > MAX_UNPACKED:
            raise BackupError(TOO_LARGE)
        if not z.eof:
            raise BackupError(DAMAGED)
        out: dict[str, bytes] = {}
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as tar:
            for info in tar:
                name = info.name
                if not info.isreg() or name in out or len(out) > MAX_MEMBERS:
                    raise BackupError(NOT_OURS)
                out[name] = tar.extractfile(info).read()
    except (zlib.error, tarfile.TarError, EOFError, OSError) as exc:
        raise BackupError(NOT_OURS) from exc
    return out


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", text)[:3])


def unpack(data: bytes) -> Backup:
    """Read and check a backup: only known members, every sha256, not from a newer gateway."""
    members = _members(data)
    try:
        manifest = json.loads(members.pop("MANIFEST.json"))
        fmt, version, sums = int(manifest["format"]), str(manifest["version"]), dict(manifest["sha256"])
        created = datetime.fromisoformat(manifest["created_at"]).isoformat()
    except (KeyError, ValueError, TypeError) as exc:
        raise BackupError(NOT_OURS) from exc
    if fmt > FORMAT or _version(version) > _version(__version__):
        raise BackupError(NEWER)
    if set(sums) != set(members) or "db.json" not in members or not all(MEMBER.match(n) for n in members):
        raise BackupError(DAMAGED)
    if any(hashlib.sha256(blob).hexdigest() != sums[n] for n, blob in members.items()):
        raise BackupError(DAMAGED)
    try:
        db = json.loads(members.pop("db.json"))
    except ValueError as exc:
        raise BackupError(DAMAGED) from exc
    if not isinstance(db, dict):
        raise BackupError(DAMAGED)
    return Backup(created, version, db, {n.removeprefix("files/"): blob for n, blob in members.items()})


# --- encryption of a file that leaves the server -----------------------------------------------------------
def _key(password: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    return Scrypt(salt=salt, length=32, **_SCRYPT).derive(password.encode("utf-8"))


def encrypt(data: bytes, password: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(_key(password, salt)).encrypt(nonce, data, MAGIC)


def decrypt(data: bytes, password: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 28 + 16:
        raise BackupError(NOT_OURS)
    body = data[len(MAGIC):]
    try:
        return AESGCM(_key(password, body[:16])).decrypt(body[16:28], body[28:], MAGIC)
    except InvalidTag as exc:
        raise BackupError(WRONG_PASSWORD) from exc


# --- the folder --------------------------------------------------------------------------------------------
def store(root: Path, data: bytes, now: datetime) -> Path:
    """Write a checked backup into the folder (0700, the file 0600) under a name of its own."""
    if not root.exists():
        root.mkdir(mode=0o700, parents=True)
    elif root.stat().st_mode & 0o077:  # /var or /etc typed by mistake must not be closed to the services
        if any(not (NAME.match(p.name) or OLD_NAME.match(p.name) or p.name == "lost+found")
               for p in root.iterdir()):
            raise BackupError(FOREIGN)
        os.chmod(root, 0o700)
    while True:
        path = root / f"mkmg-{now:%Y%m%d-%H%M%S}.tgz"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            break
        except FileExistsError:
            now += timedelta(seconds=1)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if path.read_bytes() != data:
            raise OSError(f"{path}: read back differently")
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def load(root: Path, name: str) -> bytes:
    if not NAME.match(name):
        raise BackupError(MISSING)
    path = root / name
    try:
        if path.is_symlink() or path.stat().st_size > MAX_FILE:
            raise BackupError(DAMAGED)
        return path.read_bytes()
    except FileNotFoundError as exc:
        raise BackupError(MISSING) from exc


def prune(root: Path, keep_days: int, now: datetime, keep: Path) -> list[str]:
    """Delete what is older than the term. A file counts from when it came into the folder, so an uploaded
    old backup stays; a folder of an older release counts from its name."""
    cutoff = now - timedelta(days=keep_days)
    removed = []
    for p in sorted(root.iterdir()):
        if p == keep or p.is_symlink():
            continue
        if p.is_dir() and OLD_NAME.match(p.name):
            if datetime.strptime(p.name[5:], "%Y%m%d-%H%M%S").replace(tzinfo=UTC) < cutoff:
                shutil.rmtree(p)
                removed.append(p.name)
        elif p.is_file() and NAME.match(p.name) \
                and datetime.fromtimestamp(p.stat().st_mtime, UTC) < cutoff:
            p.unlink()
            removed.append(p.name)
    return removed


def listing(root: Path) -> list[dict[str, Any]]:
    """Name, size, time and version of every backup in the folder, the newest first."""
    out = []
    for p in root.iterdir() if root.is_dir() else ():
        if not NAME.match(p.name) or p.is_symlink() or not p.is_file():
            continue
        row = {"name": p.name, "size": p.stat().st_size, "created_at": "", "version": "", "problem": ""}
        try:
            b = unpack(load(root, p.name))
            row |= {"created_at": b.created_at, "version": b.version}
        except BackupError as exc:
            row["problem"] = str(exc)
            row["created_at"] = datetime.fromtimestamp(p.stat().st_mtime, UTC).isoformat()
        out.append(row)
    return sorted(out, key=lambda r: (r["created_at"], r["name"]), reverse=True)
