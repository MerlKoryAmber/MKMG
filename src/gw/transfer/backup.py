"""Read a backup file of the other gateway: the rule database and the configuration files.

The file is data: nothing of it is run or written to disk, every size is limited. Layout (the backup): a
gzipped tar with ``Proxmox_ruledb.sql`` (COPY blocks in PostgreSQL text format), ``config_backup.tar``
(``etc/pmg/...``), ``version.txt`` and, with statistics, ``Proxmox_statdb.sql`` (skipped). Only the files
listed in ``WANTED`` are taken and the DKIM key of the selector in use: other keys, certificates and
accounts are never read.
"""

from __future__ import annotations

import gzip
import io
import re
import tarfile
import time
import zlib
from dataclasses import dataclass, field
from typing import BinaryIO

from gw.i18n import N_

MAX_UNPACKED = 4 << 30  # the statistics of a busy gateway are read through, not kept
MAX_READ = 64 << 20  # one read of the unpacked stream
MAX_HEADER = 64 << 10  # a long name in the archive
MAX_DATABASE = 32 << 20
MAX_CONFIG = 64 << 20
MAX_FILE = 4 << 20
MAX_KEY = 16 << 10
MAX_ROWS = 500_000
MAX_COLUMNS = 50
MAX_CELLS = 2_000_000
TABLES = {"objectgroup", "object", "attribut", "objectgroup_attributes", "rule", "rule_attributes",
          "rulegroup", "userprefs"}
SECONDS = 60

RULEDB, CONFIG, VERSION = "Proxmox_ruledb.sql", "config_backup.tar", "version.txt"
WANTED = {
    "etc/pmg/pmg.conf", "etc/pmg/domains", "etc/pmg/mynetworks", "etc/pmg/transport", "etc/pmg/tls_policy",
    "etc/pmg/tls_inbound_domains", "etc/pmg/ldap.conf", "etc/pmg/dkim/domains",
    "etc/mail/spamassassin/pmg-scores.cf", "etc/mail/spamassassin/custom.cf",
}
TEMPLATES = "etc/pmg/templates/"
DKIM_KEY = "etc/pmg/dkim/{}.private"
SECRET = re.compile(r"(?im)^([ \t]*bindpw)\b.*$")

NOT_A_BACKUP = N_("This is not a backup of another gateway that can be read here (a .tgz file).")
TOO_LARGE = N_("The backup is too large. Make one without statistics and upload it.")
DAMAGED = N_("The backup is damaged or incomplete.")

Row = dict[str, bytes | None]


class BackupError(ValueError):
    """``ui``: the text for the console (msgid)."""

    def __init__(self, ui: str, detail: str = "") -> None:
        super().__init__(f"{ui} {detail}".strip())
        self.ui = ui
        self.params: dict[str, object] = {}


@dataclass
class Backup:
    version: str = ""
    tables: dict[str, list[Row]] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)
    templates: list[str] = field(default_factory=list)  # names of changed templates: only told about
    dkim_key: bytes = field(default=b"", repr=False)  # of the selector in pmg.conf


class _Member(tarfile.TarInfo):
    """A long name or an extended header is read into memory whole: a made-up one could be gigabytes."""

    def _proc_member(self, tar):
        if self.type in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
                         tarfile.SOLARIS_XHDTYPE) and self.size > MAX_HEADER:
            raise BackupError(DAMAGED, "tar header")
        return super()._proc_member(tar)


class _Limited(io.RawIOBase):
    """The unpacked stream with limits on its length, on one read and on time."""

    def __init__(self, fh: BinaryIO, limit: int, deadline: float) -> None:
        self.fh, self.left, self.deadline = fh, limit, deadline

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size < 0 or size > MAX_READ or time.monotonic() > self.deadline:
            raise BackupError(TOO_LARGE)
        data = self.fh.read(size)
        self.left -= len(data)
        if self.left < 0:
            raise BackupError(TOO_LARGE)
        return data


def read(fh: BinaryIO) -> Backup:
    """The parsed backup; ``BackupError`` when the file is something else, damaged or too large."""
    found: dict[str, bytes] = {}
    limits = {RULEDB: MAX_DATABASE, CONFIG: MAX_CONFIG, VERSION: 4096}
    try:
        unpacked = _Limited(gzip.GzipFile(fileobj=fh, mode="rb"), MAX_UNPACKED, time.monotonic() + SECONDS)
        with tarfile.open(fileobj=unpacked, mode="r|", tarinfo=_Member) as tar:
            for info in tar:
                name = info.name.removeprefix("./")
                if name not in limits or not info.isreg():
                    continue
                if info.size > limits[name]:
                    raise BackupError(TOO_LARGE, name)
                data = tar.extractfile(info).read()
                if len(data) != info.size:
                    raise BackupError(DAMAGED, name)
                found[name] = data
                if len(found) == len(limits):
                    break
    except BackupError:
        raise
    except (gzip.BadGzipFile, tarfile.ReadError) as exc:
        raise BackupError(DAMAGED if found else NOT_A_BACKUP) from exc
    except (tarfile.TarError, EOFError, zlib.error, OSError, ValueError, RecursionError) as exc:
        raise BackupError(DAMAGED) from exc
    if RULEDB not in found and CONFIG not in found:
        raise BackupError(NOT_A_BACKUP)
    if RULEDB not in found or CONFIG not in found:
        raise BackupError(DAMAGED)
    out = Backup(tables=parse_dump(found.pop(RULEDB)))
    m = re.search(rb"(?m)^version:\s*([\w.+/:-]{1,64})", found.get(VERSION, b""))
    out.version = m[1].decode("ascii", "replace") if m else ""
    _config(found[CONFIG], out)
    return out


def _config(data: bytes, out: Backup) -> None:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            for info in tar:
                name = info.name.removeprefix("./").lstrip("/")
                if name.startswith(TEMPLATES) and info.isreg():
                    out.templates.append(name.removeprefix(TEMPLATES)[:100])
                if name not in WANTED or not info.isreg():
                    continue
                if info.size > MAX_FILE:
                    raise BackupError(TOO_LARGE, name)
                text = tar.extractfile(info).read().decode("utf-8", "replace")
                out.files[name] = SECRET.sub("", text) if name.endswith("ldap.conf") else text
            _dkim_key(tar, out)
    except BackupError:
        raise
    except (tarfile.TarError, EOFError, OSError, ValueError, RecursionError) as exc:
        raise BackupError(DAMAGED, CONFIG) from exc


def _dkim_key(tar: tarfile.TarFile, out: Backup) -> None:
    """The private key of the selector in use; the name of the file is known only after pmg.conf was read."""
    selector = parameters(out).get("admin", {}).get("dkim_selector", "")
    wanted = DKIM_KEY.format(selector)
    for info in tar.getmembers() if selector else []:
        if info.name.removeprefix("./").lstrip("/") == wanted and info.isreg():
            out.dkim_key = tar.extractfile(info).read() if info.size <= MAX_KEY else b"too large"


# --- COPY blocks -------------------------------------------------------------------------------------------
_COPY = re.compile(rb'^COPY\s+(?:"?public"?\.)?"?(\w+)"?\s*\(([^)]*)\)\s+FROM\s+stdin;\s*$', re.IGNORECASE)
_ESCAPE = re.compile(rb"\\(?:([0-7]{1,3})|x([0-9A-Fa-f]{1,2})|(.))", re.DOTALL)
_LETTERS = {b"b": b"\b", b"f": b"\f", b"n": b"\n", b"r": b"\r", b"t": b"\t", b"v": b"\v"}


def _unescape(m: re.Match[bytes]) -> bytes:
    if m[1] is not None:
        return bytes([int(m[1], 8) & 255])
    return bytes([int(m[2], 16)]) if m[2] is not None else _LETTERS.get(m[3], m[3])


def parse_dump(data: bytes) -> dict[str, list[Row]]:
    """Table → rows (column → bytes, None for NULL). Only the COPY blocks of ``TABLES`` are kept."""
    tables: dict[str, list[Row]] = {}
    columns: list[str] | None = None
    wanted = False
    rows: list[Row] = []
    total = cells_read = 0
    for raw in io.BytesIO(data):  # line by line: a list of all lines would take many times the file
        line = raw.removesuffix(b"\n")
        if columns is None:
            m = _COPY.match(line.rstrip(b"\r")) if line[:4].upper() == b"COPY" else None
            if m:
                if m[2].count(b",") >= MAX_COLUMNS:
                    raise BackupError(DAMAGED, RULEDB)
                columns = [c.strip().strip(b'"').decode("ascii", "replace").lower() for c in m[2].split(b",")]
                name = m[1].decode("ascii").lower()
                wanted = name in TABLES
                rows = tables.setdefault(name, []) if wanted else []
            continue
        if line.rstrip(b"\r") == b"\\.":
            columns = None
            continue
        if not wanted:
            continue
        total, cells_read = total + 1, cells_read + len(columns)
        if total > MAX_ROWS or cells_read > MAX_CELLS:
            raise BackupError(TOO_LARGE, RULEDB)
        if line.count(b"\t") != len(columns) - 1:
            raise BackupError(DAMAGED, RULEDB)
        cells = line.split(b"\t")
        rows.append({c: None if v == b"\\N" else _ESCAPE.sub(_unescape, v) if b"\\" in v else v
                     for c, v in zip(columns, cells, strict=True)})
    if columns is not None or "rule" not in tables or "object" not in tables or "objectgroup" not in tables:
        raise BackupError(DAMAGED, RULEDB)
    return tables


def bytea(value: bytes | None) -> str:
    """A BYTEA cell as text: the hex form (``\\x…``) or the older escape form."""
    if value is None:
        return ""
    if value.startswith(b"\\x"):
        try:
            value = bytes.fromhex(value[2:].decode("ascii"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise BackupError(DAMAGED, RULEDB) from exc
    elif b"\\" in value:
        value = re.sub(rb"\\([0-3][0-7]{2}|\\)",
                       lambda m: b"\\" if m[1] == b"\\" else bytes([int(m[1], 8)]), value)
    return text(value)


def text(value: bytes | None) -> str:
    return (value or b"").decode("utf-8", "replace").replace("\x00", "")


def number(value: bytes | None, default: int = 0) -> int:
    try:
        return int(value) if value is not None else default
    except ValueError as exc:
        raise BackupError(DAMAGED, RULEDB) from exc


# --- section files (pmg.conf, ldap.conf) ------------------------------------------------------------------
_HEADER = re.compile(r"^(\w+):\s*(\S+)\s*$")
_LINE = re.compile(r"^\s+(\S+)(?:\s+(.*?))?\s*$")


def sections(content: str) -> list[tuple[str, str, dict[str, str]]]:
    """``type: name`` blocks with indented ``key value`` lines (PVE::SectionConfig); a bare key is a flag."""
    out: list[tuple[str, str, dict[str, str]]] = []
    for line in content.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if m := _HEADER.match(line):
            out.append((m[1].lower(), m[2], {}))
        elif out and (m := _LINE.match(line)):
            out[-1][2][m[1]] = "1" if m[2] is None else m[2]
    return out


def parameters(backup: Backup) -> dict[str, dict[str, str]]:
    """pmg.conf: section → its parameters."""
    out: dict[str, dict[str, str]] = {}
    for _type, name, values in sections(backup.files.get("etc/pmg/pmg.conf", "")):
        out.setdefault(name, {}).update(values)
    return out
