"""Macros in Office documents (ADR-0033): only whether there are any, nothing is run or judged.

Used by ``gw.mail.archive_worker`` inside its own process (limits of time and memory), so standard library
only. ``scan`` looks at one piece of data that is not a zip:

* a compound file (doc, xls, ppt, vbaProject.bin, msg): the VBA storage, Excel 4.0 macro sheets, the VBA of a
  PowerPoint file (packed inside its stream);
* XML: Word 2003 and "flat" documents (LibreOffice too), ``[Content_Types].xml`` and macro sheets of docm,
  xlsm, pptm, xlsb;
* MHTML and the "ActiveMime" files in it.

What is embedded in it is handed back for the worker to open. Not looked for: objects in RTF, scripts in PDF.
Only ``wanted`` runs in the process of the filter: one pass over the data, nothing is unpacked or parsed.
"""

from __future__ import annotations

import base64
import re
import struct
import zlib
from collections.abc import Callable
from email import message_from_bytes
from xml.parsers import expat

OLE = bytes.fromhex("D0CF11E0A1B11AE1")
ZIP = b"PK\x03\x04"
ACTIVE = b"ActiveMim"  # nine bytes: a whole number of base64 groups
FREE = 0xFFFFFFFA  # sector numbers from here on are marks: end of chain, free, tables
BUDGET = 256 * 1024 * 1024  # bytes put together from one document: chains may be made to overlap
PEEK = 2048  # how far into an embedded "package" its file may begin
TYPES = "[content_types].xml"
# LibreOffice Basic and scripts; script-lb.xml and script-lc.xml are only lists
ODF_MACRO = re.compile(r"^(Basic/[^/]+/(?!script-l[bc]\.xml$)[^/]+\.xml|Scripts/.*[^/])$", re.I)

_MACRO_TYPE = re.compile(r"\s*application/vnd\.ms-(office\.vbaProject|excel\.(intl)?macrosheet)\b", re.I)
_ROOT = re.compile(rb"<([^\s<>/:]{1,200}:)?(package|wordDocument|macrosheet|document)[\s/>]")
_EBCDIC = "<?xml".encode("cp037")
_XML = re.compile(rb"\s*<")
_MIME = re.compile(rb"^(mime-version|content-(type|transfer-encoding|location))[ \t]*:", re.I | re.M)
_CODED = b"QWN0aXZlTWlt"  # base64 of ACTIVE
_VBA_ENTRY = re.compile("_VBA_PROJECT\0".encode("utf-16le"), re.I)


class Found(Exception):
    """There is a macro: nothing else has to be looked at."""


class Unseen(Exception):
    """The data cannot be read to the end; the reason is a word the console knows."""


class Budget:
    """What may be spent on one document; ``tick`` raises when the time is over."""

    def __init__(self, tick: Callable[[], None]):
        self.left, self.tick = BUDGET, tick

    def spend(self, n: int) -> None:
        self.tick()
        self.left -= n
        if self.left < 0:
            raise Unseen("size")

    def unpack(self, data: bytes) -> bytes:
        self.tick()
        try:
            z = zlib.decompressobj()
            out = z.decompress(data, max(self.left, 0) + 1)
        except zlib.error as exc:
            raise Unseen("format") from exc
        self.spend(len(out))
        return out


def _plain(data: bytes) -> bytes:
    """UTF-16 text as UTF-8; anything else as it is."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace").encode("utf-8", "replace")
    if data[:2] in (b"<\0", b"\0<"):
        return data.decode("utf-16le" if data[0] else "utf-16be", "replace").encode("utf-8", "replace")
    if data.startswith(_EBCDIC):
        return data.decode("cp037", "replace").encode("utf-8", "replace")
    return data.removeprefix(b"\xef\xbb\xbf")


def _is_mime(text: bytes) -> bool:
    """However it begins: programs forgive lines before the headers."""
    return not text.startswith(ZIP) and (_MIME.search(text, 0, 1 << 20) is not None or _CODED in text)


def wanted(data: bytes) -> bool:
    """May it be a document ``scan`` knows? (A zip is known to the archive check.)"""
    if data.startswith((OLE, ACTIVE)):
        return True
    text = _plain(data)
    return _ROOT.search(text) is not None if _XML.match(text) else _is_mime(text)


class Compound:
    """A compound file: its directory and streams."""

    def __init__(self, data: bytes, budget: Budget):
        if len(data) < 512:
            raise Unseen("format")
        self.data, self.budget = data, budget
        shift, mini = struct.unpack_from("<HH", data, 30)
        if shift not in (9, 12) or mini != 6:
            raise Unseen("format")
        self.size = 1 << shift
        n_fat, first_dir, self.cutoff, first_mini, _n, first_difat = struct.unpack_from("<II4xIIII", data, 44)
        per = self.size // 4
        tables = [s for s in struct.unpack_from("<109I", data, 76) if s < FREE]
        seen: set[int] = set()
        while first_difat < FREE and first_difat not in seen:
            seen.add(first_difat)
            *more, first_difat = struct.unpack(f"<{per}I", self._sector(first_difat))
            tables += [s for s in more if s < FREE]
        self.fat: list[int] = []
        for s in tables[:n_fat]:
            self.fat += struct.unpack(f"<{per}I", self._sector(s))
        raw = self._chain(first_dir)
        self.entries = []  # (name, type, first sector, size)
        for i in range(0, len(raw), 128):
            length, kind = struct.unpack_from("<HB", raw, i + 64)
            if kind in (1, 2, 5):
                name = raw[i:i + min(max(length - 2, 0), 62)].decode("utf-16le", "replace")
                start, size = struct.unpack_from("<II", raw, i + 116)
                self.entries.append((name, kind, start, size))
        self.mini_fat: list[int] = []
        if first_mini < FREE:
            table = self._chain(first_mini)
            self.mini_fat = list(struct.unpack(f"<{len(table) // 4}I", table))
        root = next((e for e in self.entries if e[1] == 5), None)
        self.mini = self._chain(root[2]) if root and root[2] < FREE and self.mini_fat else b""

    def _sector(self, n: int) -> bytes:
        at = (n + 1) * self.size
        part = self.data[at:at + self.size]
        if not part:
            raise Unseen("format")
        self.budget.spend(self.size)
        return part.ljust(self.size, b"\0")  # the last sector may be cut short

    def _chain(self, n: int, limit: int | None = None) -> bytes:
        out, seen = [], set()
        while n < FREE and (limit is None or len(out) * self.size < limit):
            if n in seen or n >= len(self.fat):
                raise Unseen("format")
            seen.add(n)
            out.append(self._sector(n))
            n = self.fat[n]
        return b"".join(out)

    def read(self, entry: tuple[str, int, int, int], limit: int | None = None) -> bytes:
        _name, _kind, n, size = entry
        size = size if limit is None else min(size, limit)
        if not size:
            return b""
        if entry[3] >= self.cutoff:
            return self._chain(n, size)[:size]
        out, seen = [], set()
        while n < FREE and len(out) * 64 < size:
            if n in seen or n >= len(self.mini_fat):
                raise Unseen("format")
            seen.add(n)
            self.budget.spend(64)
            out.append(self.mini[n * 64:n * 64 + 64])
            n = self.mini_fat[n]
        return b"".join(out)[:size]


def _macro_sheets(book: bytes, budget: Budget) -> str | None:
    """Excel 4.0 macro sheets among the sheets of a workbook (BIFF)."""
    at, locked = 0, False
    while at + 4 <= len(book):
        budget.tick()
        kind, length = struct.unpack_from("<HH", book, at)
        body = book[at + 4:at + 4 + min(length, 8)]
        if kind == 0x2F:  # FILEPASS: from here on the contents are encrypted
            locked = True
        elif kind == 0x85 and not locked and len(body) > 5 and body[5] == 1:
            raise Found
        elif kind == 0x0A:
            return "encrypted" if locked else None
        at += 4 + length
    return "encrypted" if locked else "format"


def _slides_objects(stream: bytes, budget: Budget, out: list[bytes]) -> str | None:
    """Compound files packed into the stream of a PowerPoint file (its VBA is one of them)."""
    at = 0
    while at + 8 <= len(stream):
        budget.tick()
        head, kind, length = struct.unpack_from("<HHI", stream, at)
        if at + 8 + length > len(stream):
            return "format"
        if kind == 0x2F14:  # CryptSession10Container
            return "encrypted"
        if kind == 0x1011:
            body = stream[at + 8:at + 8 + length]
            if head >> 4:  # packed: the size, then zlib
                body = budget.unpack(body[4:])
            if body.startswith((OLE, ZIP)):
                out.append(body)
        at += 8 + length
    return None


def _compound(data: bytes, budget: Budget) -> tuple[str | None, list[bytes]]:
    try:
        f = Compound(data, budget)
    except Unseen as exc:
        # damaged, yet a program may repair it: is the VBA stream named in what looks like the directory
        if any(m.start() % 128 == 0 for m in _VBA_ENTRY.finditer(data)):
            raise Found from exc
        return str(exc), []
    names = {(name.lower(), kind) for name, kind, _s, _n in f.entries}
    if ("vba", 1) in names or ("_vba_project", 2) in names:
        raise Found
    why = "encrypted" if {("encryptedpackage", 2), ("encryptedsummary", 2)} & names else None
    inner: list[bytes] = []
    for e in f.entries:
        if e[1] != 2:
            continue
        name = e[0].lower()
        try:
            if name in ("workbook", "book"):
                why = _macro_sheets(f.read(e), budget) or why
            elif name == "powerpoint document":
                why = _slides_objects(f.read(e), budget, inner) or why
            else:
                head = f.read(e, PEEK)
                at = min((i for i in (head.find(OLE), head.find(ZIP)) if i >= 0), default=-1)
                if at == 0 or (at > 0 and name.endswith("ole10native")):
                    inner.append(f.read(e)[at:])
        except Unseen as exc:
            why = why or str(exc)
    return why, inner


def _first(text: bytes) -> re.Match | None:
    """Is the first element one of ours? Declarations and comments before it do not count."""
    at = text.find(b"<")
    while at >= 0 and text[at + 1:at + 2] in (b"?", b"!"):
        after = text.find(b"-->", at) if text.startswith(b"<!--", at) else at + 1
        at = text.find(b"<", after) if after >= 0 else -1
    return _ROOT.match(text, at) if at >= 0 else None


class _Other(Exception):
    """XML that is no document of ours."""


def _xml(name: str, data: bytes, budget: Budget) -> tuple[bool, str | None, list[bytes]]:
    """A real parser: a word in the text of an article is not a macro, one written with &#...; is."""
    root: list[str] = []
    coded: list[str] | None = None
    odd: list[str] = []
    inner: list[bytes] = []
    types = name.rpartition("/")[2].lower() == TYPES

    def start(tag: str, attrs: dict[str, str]) -> None:
        nonlocal coded
        budget.tick()
        space, _, tag = tag.rpartition(" ")
        if not root:
            if tag == "macrosheet":
                raise Found
            if not (tag == "wordDocument" or (tag == "package" and "xmlpackage" in space.lower())
                    or (tag == "document" and "opendocument" in space) or (types and tag == "Types")):
                raise _Other
            root.append(tag)
        if tag == "module" and root[0] == "document" and "openoffice" in space:  # LibreOffice Basic
            raise Found
        if coded is not None:
            odd.append("format")  # something inside of what should be base64 only
        for key, value in attrs.items():
            key = key.rpartition(" ")[2].lower()
            if (key == "contenttype" and _MACRO_TYPE.match(value)) or (
                    key == "macrospresent" and value.strip().lower() in ("yes", "true", "on", "1")):
                raise Found
        coded = [] if tag.lower() in ("bindata", "binarydata", "binary-data") else None

    def chars(text: str) -> None:
        if coded is not None:
            budget.spend(len(text))
            coded.append(text)

    def end(_tag: str) -> None:
        nonlocal coded
        if coded:
            text = re.sub(r"[^A-Za-z0-9+/]", "", "".join(coded))
            text = text[:len(text) - (len(text) % 4 == 1)]
            blob = base64.b64decode(text + "=" * (-len(text) % 4))
            if blob.startswith((ACTIVE, OLE, ZIP)):
                inner.append(blob)
        coded = None

    parser = expat.ParserCreate(namespace_separator=" ")
    parser.buffer_text = True
    parser.StartElementHandler, parser.EndElementHandler, parser.CharacterDataHandler = start, end, chars
    try:
        parser.Parse(data, True)
    except _Other:
        return False, None, []
    except expat.ExpatError:
        m = _first(plain := _plain(data))
        ours = root or types or (m and (m[2] != b"document" or b"opendocument" in plain))
        return (True, "format", inner) if ours else (False, None, [])
    except Unseen as exc:
        return True, str(exc), inner
    return True, odd[0] if odd else None, inner


def _mime(text: bytes, budget: Budget) -> tuple[bool, str | None, list[bytes]]:
    inner = []
    for part in message_from_bytes(text).walk():
        budget.tick()
        if not part.is_multipart():
            body = part.get_payload(decode=True) or b""
            if body.startswith((ACTIVE, OLE, ZIP)):
                inner.append(body)
    lost = _CODED in text and not any(b.startswith(ACTIVE) for b in inner)
    return lost or any(not b.startswith(ZIP) for b in inner), "format" if lost else None, inner


def _active(data: bytes, budget: Budget) -> tuple[bool, str | None, list[bytes]]:
    for at in (0x32, 0x22A):
        if data[at:at + 1] == b"\x78":
            body = budget.unpack(data[at:])
            return True, None if body.startswith(OLE) else "format", [body]
    return True, "format", []


def scan(name: str, data: bytes,
         tick: Callable[[], None] = lambda: None) -> tuple[bool, str | None, list[bytes]]:
    """(is it a document, why not everything was seen, embedded files to look into). Raises ``Found``."""
    budget = Budget(tick)
    try:
        if data.startswith(OLE):
            return True, *_compound(data, budget)
        if data.startswith(ACTIVE):
            return _active(data, budget)
        text = _plain(data)
        if _XML.match(text):
            if name.rpartition("/")[2].lower() != TYPES and not _ROOT.search(text):
                return False, None, []
            return _xml(name, data, budget)
        return _mime(text, budget) if _is_mime(text) else (False, None, [])
    except Unseen as exc:
        return True, str(exc), []
