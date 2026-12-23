"""Macros in Office documents (ADR-0033): only whether there are any, nothing is run or judged.

Used by ``gw.mail.archive_worker`` inside its own process (limits of time and memory), so standard library
only. ``scan`` looks at one piece of data that is not a zip:

* a compound file (doc, xls, ppt, vbaProject.bin, msg): the VBA storage, Excel 4.0 macro sheets, the VBA of a
  PowerPoint file (packed inside its stream);
* XML: Word 2003 and "flat" documents, ``[Content_Types].xml`` of docm, xlsm, pptm, xlsb; MHTML.

What is embedded in it is handed back for the worker to open. Not looked for: objects in RTF, scripts in PDF.
"""

from __future__ import annotations

import base64
import re
import struct
import zlib

OLE = bytes.fromhex("D0CF11E0A1B11AE1")
ZIP = b"PK\x03\x04"
FREE = 0xFFFFFFFA  # sector numbers from here on are marks: end of chain, free, tables
BUDGET = 256 * 1024 * 1024  # bytes put together from one compound file: chains may be made to overlap
PEEK = 2048  # how far into an embedded "package" its file may begin
# names of files that are documents: an archive that could not be opened in full may hide a macro in them
NAMES = re.compile(r"\.(do[ct][xm]?|xl[stamw][xmb]?|xlsb|pp[tsa][xm]?|rtf|od[tspgf]|ot[tsp]|mht(ml)?)$", re.I)
# LibreOffice Basic and scripts; script-lb.xml and script-lc.xml are only lists
ODF_MACRO = re.compile(r"^(Basic/[^/]+/(?!script-l[bc]\.xml$)[^/]+\.xml|Scripts/.*[^/])$", re.I)

_MARKS = re.compile(rb"application/vnd\.ms-(office\.vbaProject|excel\.(intl)?macrosheet)\b"
                    rb"|macrosPresent\s*=\s*[\"']yes", re.I)
_ACTIVE = b"QWN0aXZlTWlt"  # base64 of "ActiveMime": a packed compound file in Word XML and MHTML
_BASE64 = re.compile(rb"[A-Za-z0-9+/=\s]+")
_TEXT = re.compile(rb"\s*(<|[A-Za-z-]+:)")
_VBA_ENTRY = re.compile("_VBA_PROJECT\0".encode("utf-16le"), re.I)


class Unseen(Exception):
    """The data cannot be read to the end; the reason is a word the console knows."""


def _plain(data: bytes) -> bytes:
    """UTF-16 text as UTF-8; anything else as it is."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace").encode("utf-8", "replace")
    return data.removeprefix(b"\xef\xbb\xbf")


def is_text(data: bytes) -> bool:
    """XML or MHTML with something in it that has to do with macros."""
    head = _plain(data[:1024])
    if not _TEXT.match(head):
        return False
    text = _plain(data)
    return _ACTIVE in text or _MARKS.search(text) is not None


def wanted(data: bytes) -> bool:
    return data.startswith(OLE) or is_text(data)


class Compound:
    """A compound file: its directory and streams."""

    def __init__(self, data: bytes):
        if len(data) < 512:
            raise Unseen("format")
        self.data, self.left = data, BUDGET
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
        self.left -= self.size
        if self.left < 0:
            raise Unseen("size")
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
            out.append(self.mini[n * 64:n * 64 + 64])
            n = self.mini_fat[n]
        return b"".join(out)[:size]


def _macro_sheets(book: bytes) -> tuple[bool, str | None]:
    """Excel 4.0 macro sheets among the sheets of a workbook (BIFF)."""
    at, locked = 0, False
    while at + 4 <= len(book):
        kind, length = struct.unpack_from("<HH", book, at)
        body = book[at + 4:at + 4 + length]
        if kind == 0x2F:  # FILEPASS: from here on the contents are encrypted
            locked = True
        elif kind == 0x85 and not locked and len(body) > 5 and body[5] == 1:
            return True, None
        elif kind == 0x0A:
            return False, "encrypted" if locked else None
        at += 4 + length
    return False, "encrypted" if locked else "format"


def _slides_objects(stream: bytes) -> tuple[list[bytes], str | None]:
    """Compound files packed into the stream of a PowerPoint file (its VBA is one of them)."""
    out, at, left = [], 0, BUDGET
    while at + 8 <= len(stream):
        head, kind, length = struct.unpack_from("<HHI", stream, at)
        body = stream[at + 8:at + 8 + length]
        if len(body) < length:
            return out, "format"
        if kind == 0x2F14:  # CryptSession10Container
            return out, "encrypted"
        if kind == 0x1011:
            if head >> 4:  # packed: the size, then zlib
                try:
                    unpack = zlib.decompressobj()
                    body = unpack.decompress(body[4:], left)
                    if unpack.unconsumed_tail:
                        return out, "size"
                except zlib.error:
                    return out, "format"
            left -= len(body)
            if left <= 0:
                return out, "size"
            if body.startswith((OLE, ZIP)):
                out.append(body)
        at += 8 + length
    return out, None


def _compound(data: bytes) -> tuple[bool, str | None, list[bytes]]:
    try:
        f = Compound(data)
    except Unseen as exc:
        # damaged, yet a program may repair it: is the VBA stream named in what looks like the directory
        found = any(m.start() % 128 == 0 for m in _VBA_ENTRY.finditer(data))
        return found, None if found else str(exc), []
    names = {(name.lower(), kind) for name, kind, _s, _n in f.entries}
    if ("vba", 1) in names or ("_vba_project", 2) in names:
        return True, None, []
    why = "encrypted" if {("encryptedpackage", 2), ("encryptedsummary", 2)} & names else None
    inner: list[bytes] = []
    for e in f.entries:
        if e[1] != 2:
            continue
        name = e[0].lower()
        try:
            if name in ("workbook", "book"):
                found, more = _macro_sheets(f.read(e))
                if found:
                    return True, None, []
                why = why or more
            elif name == "powerpoint document":
                objects, more = _slides_objects(f.read(e))
                inner += objects
                why = why or more
            else:
                head = f.read(e, PEEK)
                at = min((i for i in (head.find(OLE), head.find(ZIP)) if i >= 0), default=-1)
                if at == 0 or (at > 0 and name.endswith("ole10native")):
                    inner.append(f.read(e)[at:])
        except Unseen as exc:
            why = why or str(exc)
    return False, why, inner


def _packed_in_text(text: bytes) -> tuple[list[bytes], str | None]:
    out, why, at = [], None, text.find(_ACTIVE)
    while at >= 0:
        m = _BASE64.match(text, at)
        coded = re.sub(rb"[\s=]", b"", m[0])
        try:
            raw = base64.b64decode(coded[:len(coded) // 4 * 4])
            for start in (0x32, 0x22A):
                if raw[start:start + 1] == b"\x78":
                    unpack = zlib.decompressobj()
                    body = unpack.decompress(raw[start:], BUDGET)
                    if body.startswith(OLE):
                        out.append(body)
                    break
            else:
                why = "format"
        except (ValueError, zlib.error):
            why = "format"
        at = text.find(_ACTIVE, m.end())
    return out, why


def scan(data: bytes) -> tuple[bool, str | None, list[bytes]]:
    """(macros found, why not everything was seen, embedded files to look into)."""
    if data.startswith(OLE):
        return _compound(data)
    text = _plain(data)
    if _MARKS.search(text):
        return True, None, []
    inner, why = _packed_in_text(text)
    return False, why, inner
