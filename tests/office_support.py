"""Office documents made by hand for the tests of the macro check (ADR-0033): no real macro anywhere."""

from __future__ import annotations

import base64
import io
import struct
import zipfile
import zlib

END, FREE = 0xFFFFFFFE, 0xFFFFFFFF


def compound(*items, small=False):
    """A compound file. ``items``: "Name" is a storage, ("Name", bytes) a stream; all in one flat directory.

    Streams are padded to 4096 bytes, or with ``small`` kept short in the mini stream."""
    sectors, fat = [], []

    def add(data):
        if not data:
            return END
        first, n = len(sectors), -(-len(data) // 512)
        for i in range(n):
            sectors.append(data[i * 512:(i + 1) * 512].ljust(512, b"\0"))
            fat.append(len(sectors) if i < n - 1 else END)
        return first

    mini, mini_fat, entries = b"", [], []
    for it in items:
        name, data = (it, None) if isinstance(it, str) else it
        if data is None:
            entries.append((name, 1, 0, 0))
        elif small:
            first, n = len(mini_fat), -(-len(data) // 64)
            mini_fat += [*range(first + 1, first + n), END]
            mini += data.ljust(n * 64, b"\0")
            entries.append((name, 2, first, len(data)))
        else:
            data = data.ljust(4096, b"\0")
            entries.append((name, 2, add(data), len(data)))
    root = ("Root Entry", 5, add(mini), len(mini))
    first_mini = add(b"".join(struct.pack("<I", n) for n in mini_fat).ljust(512, b"\xff")) if mini_fat else END
    raw = b""
    for name, kind, start, size in (root, *entries):
        text = (name + "\0").encode("utf-16le")
        raw += (text.ljust(64, b"\0") + struct.pack("<HBB3I", len(text), kind, 1, FREE, FREE, FREE)
                + bytes(36) + struct.pack("<II", start, size) + bytes(4))
    raw += (bytes(68) + struct.pack("<3I", FREE, FREE, FREE) + bytes(48)) * (-(len(entries) + 1) % 4)
    directory = add(raw)
    tables = -(-(len(sectors) + 1) // 127)
    first_table = len(sectors)
    fat += [0xFFFFFFFD] * tables
    table = struct.pack(f"<{len(fat)}I", *fat).ljust(tables * 512, b"\xff")
    head = (bytes.fromhex("D0CF11E0A1B11AE1") + bytes(16) + struct.pack("<5H", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
            + struct.pack("<9I", 0, tables, directory, 0, 4096, first_mini, 1 if mini_fat else 0, END, 0))
    places = [first_table + i for i in range(tables)]
    return head + struct.pack("<109I", *places, *[FREE] * (109 - tables)) + b"".join(sectors) + table


VBA = compound("VBA", ("_VBA_PROJECT", b"\xcc\x61"), ("dir", b"x"))


def zipped(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()


def docx(extra=None, types=b""):
    return zipped({"[Content_Types].xml": b'<?xml version="1.0"?><Types xmlns="t">' + types + b"</Types>",
                   "word/document.xml": b"<w:document/>", **(extra or {})})


def docm(vba=VBA):
    return docx({"word/vbaProject.bin": vba})


def workbook(*kinds, locked=False):
    """The stream of an xls with sheets of these kinds (0: a sheet, 1: Excel 4.0 macros)."""
    def rec(kind, body):
        return struct.pack("<HH", kind, len(body)) + body

    return (rec(0x809, bytes(16)) + (rec(0x2F, bytes(6)) if locked else b"")
            + b"".join(rec(0x85, bytes(5) + bytes([k]) + b"\x01\0S") for k in kinds) + rec(0x0A, b""))


def slides(inner, packed=True):
    """The stream of a ppt with a compound file in it."""
    body = struct.pack("<I", len(inner)) + zlib.compress(inner) if packed else inner
    rest = 4096 - 16 - len(body)
    return (struct.pack("<HHI", 0x10 if packed else 0, 0x1011, len(body)) + body
            + struct.pack("<HHI", 0, 1, max(rest, 0)) + bytes(max(rest, 0)))


def active(inner):
    """The "ActiveMime" wrapping of Word XML and MHTML."""
    return base64.encodebytes(b"ActiveMime" + bytes(40) + zlib.compress(inner))
