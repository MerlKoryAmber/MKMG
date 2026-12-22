"""Opens archives in a process of its own (ADR-0023); started by ``gw.mail.archive``, standard library only.

stdin: one line of JSON ``{"items": [{"name", "size"}], "files", "depth", "bytes", "seconds", "memory",
"clamd": [host, port] or null}``, then the bytes of the items one after another. stdout: one JSON object
``{"items": [{"archive", "document", "files", "encrypted", "partial", "virus"}], "clamd_error"}``.

Whatever a hostile archive does to the C library happens here: this process has limits of time and memory,
writes no files and starts no programs. Contents go to clamd in pieces and are never stored.
"""

from __future__ import annotations

import ctypes as C
import json
import re
import socket
import struct
import sys
import time

CHUNK = 64 * 1024
EOF, WARN = 1, -20
FORMATS = ("zip", "7zip", "rar", "rar5", "tar", "gnutar", "cab", "iso9660", "lha")
# never "all": grzip, lrzip and lzop start external programs
FILTERS = ("gzip", "bzip2", "xz", "lzma", "zstd", "lz4", "compress", "lzip")
PACKED = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ\0", b"\x5d\x00\x00", b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18",
          b"\x1f\x9d", b"LZIP")
MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"PK00", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07",
         b"MSCF")
ISO_AT, HEAD, TAIL = 0x8001, 0x8001 + 5, 65557  # bytes looked at: the start, the end
# a file with such a name that cannot be opened is reported as not checked, not as "no archive"
NAMES = re.compile(r"\.(zipx?|7z|rar|r\d\d|ace|arj|cab|t?gz|t?bz2?|t?xz|zst|lz|lz4|lzh|lha|iso|img|tar|z)$",
                   re.I)
OFFICE = re.compile(r"\.(do[ct][xm]|xl[st][xmb]|xlam|pp[tsa][xm]|od[tspgf]|ot[tsp]|vs[dst][xm]|xps|oxps)$",
                    re.I)
PACKED_NAME = re.compile(r"\.(gz|bz2?|xz|lzma|zst|lz4|lz|z)$", re.I)
TAR_NAME = re.compile(r"\.(tgz|tbz2?|txz)$", re.I)


class Stop(Exception):
    """A limit was reached; the rest is not checked."""


class ClamdDown(Exception):
    pass


def library():
    lib = C.CDLL("archiveint.dll" if sys.platform == "win32" else "libarchive.so.13")
    for name, res, args in (
            ("archive_read_new", C.c_void_p, []),
            ("archive_read_open_memory", C.c_int, [C.c_void_p, C.c_char_p, C.c_size_t]),
            ("archive_read_next_header", C.c_int, [C.c_void_p, C.POINTER(C.c_void_p)]),
            ("archive_read_data", C.c_ssize_t, [C.c_void_p, C.c_void_p, C.c_size_t]),
            ("archive_read_has_encrypted_entries", C.c_int, [C.c_void_p]),
            ("archive_read_free", C.c_int, [C.c_void_p]),
            ("archive_filter_code", C.c_int, [C.c_void_p, C.c_int]),
            ("archive_error_string", C.c_char_p, [C.c_void_p]),
            ("archive_entry_pathname_w", C.c_wchar_p, [C.c_void_p]),
            ("archive_entry_pathname", C.c_char_p, [C.c_void_p]),
            ("archive_entry_filetype", C.c_uint, [C.c_void_p]),
            ("archive_entry_is_encrypted", C.c_int, [C.c_void_p])):
        f = getattr(lib, name)
        f.restype, f.argtypes = res, args
    return lib


def is_archive(head: bytes, tail: bytes) -> bool:
    return (head.startswith(MAGIC) or head.startswith(PACKED) or head[257:262] == b"ustar"
            or head[ISO_AT:ISO_AT + 5] == b"CD001" or re.match(rb"..-lh[0-9dsz]-", head[:7], re.S) is not None
            or b"PK\x05\x06" in tail)  # a zip behind other data opens as a zip


def text(raw: bytes) -> str:
    for enc in ("utf-8", "cp866"):  # names in old zips from Windows
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            pass
    return raw.decode("latin-1")


def clean(name: str) -> str:
    """One printable line. A long name keeps its end: the extension decides whether the file is dangerous."""
    name = "".join(c if c.isprintable() else "?" for c in name.replace("\\", "/"))
    return name if len(name) <= 255 else name[:127] + "…" + name[-127:]


class Clamd:
    """One INSTREAM session: the contents of one file."""

    def __init__(self, addr, left: float):
        try:
            self.sock = socket.create_connection(tuple(addr), timeout=max(left, 0.1))
            self.sock.sendall(b"zINSTREAM\0")
        except TimeoutError as exc:
            raise Stop("time") from exc
        except OSError as exc:
            raise ClamdDown(f"clamd: {exc}") from exc

    def send(self, data: bytes) -> None:
        try:
            self.sock.sendall(struct.pack("!I", len(data)) + data)
        except TimeoutError as exc:
            raise Stop("time") from exc
        except OSError as exc:
            raise ClamdDown(f"clamd: {exc}") from exc

    def verdict(self) -> str:
        try:
            self.sock.sendall(struct.pack("!I", 0))
            out = b""
            while part := self.sock.recv(4096):
                out += part
        except TimeoutError as exc:
            raise Stop("time") from exc
        except OSError as exc:
            raise ClamdDown(f"clamd: {exc}") from exc
        reply = out.rstrip(b"\0\n").decode("utf-8", errors="replace")
        if reply.endswith(" FOUND"):
            return reply.removeprefix("stream: ").removesuffix(" FOUND")
        if reply.endswith(": OK"):
            return ""
        raise ClamdDown(f"clamd answered: {reply[:200]}")

    def close(self) -> None:
        self.sock.close()


class Reader:
    def __init__(self, job: dict):
        self.lib = library()
        self.files_left, self.max_depth, self.bytes_left = job["files"], job["depth"], job["bytes"]
        self.end = time.monotonic() + job["seconds"]
        self.clamd = job.get("clamd")
        self.buf = C.create_string_buffer(CHUNK)

    def item(self, name: str, data: bytes) -> dict:
        out = {"archive": False, "document": False, "files": [], "encrypted": False, "partial": None,
               "virus": None}
        try:
            self.open(name, data, 1, out, "")
        except Stop as exc:
            out["archive"], out["partial"] = True, str(exc)
        except MemoryError:
            out["archive"], out["partial"] = True, "memory"
        return out

    def _tick(self) -> None:
        if time.monotonic() >= self.end:
            raise Stop("time")

    def open(self, name: str, data: bytes, depth: int, out: dict, path: str) -> None:
        """List and scan one archive; the archives in it too, up to the depth limit."""
        self._tick()
        if not is_archive(data[:HEAD], data[-TAIL:]):
            if NAMES.search(name):
                out["archive"] = True
                out["partial"] = out["partial"] or "format"
            return
        if depth > self.max_depth:
            out["partial"] = out["partial"] or "depth"  # the files next to it are still looked at
            return
        lib = self.lib
        a = lib.archive_read_new()
        try:
            for kind, names in (("filter", FILTERS), ("format", FORMATS)):
                for n in names:
                    f = getattr(lib, f"archive_read_support_{kind}_{n}", None)
                    if f is not None:
                        f.argtypes = [C.c_void_p]
                        f(a)
            packed = data.startswith(PACKED)
            if packed:  # one compressed file without an archive around it
                lib.archive_read_support_format_raw.argtypes = [C.c_void_p]
                lib.archive_read_support_format_raw(a)
            self._entries(a, name, data, depth, out, path, packed)
        finally:
            lib.archive_read_free(a)

    def _entries(self, a, name: str, data: bytes, depth: int, out: dict, path: str, packed: bool) -> None:
        lib = self.lib
        found: list[str] = []
        entry = C.c_void_p()
        why = None
        if lib.archive_read_open_memory(a, data, len(data)) < WARN:
            why = self._error(a)
        while why is None:
            self._tick()
            rc = lib.archive_read_next_header(a, C.byref(entry))
            if rc == EOF:
                break
            if rc < WARN:
                why = self._error(a)
                break
            if packed and not lib.archive_filter_code(a, 0):  # "raw" took it as it is: not compressed at all
                return
            if self.files_left <= 0:
                out["archive"] = True
                out["files"] += [path + n for n in found]
                raise Stop("files")
            self.files_left -= 1
            if lib.archive_entry_filetype(entry) & 0o170000 == 0o040000:
                continue
            wide = lib.archive_entry_pathname_w(entry)
            inner = clean(wide if wide else text(lib.archive_entry_pathname(entry) or b"?"))
            if packed and inner == "data":  # the raw format has no name of its own
                inner = TAR_NAME.sub(".tar", PACKED_NAME.sub("", name)).rpartition("/")[2] or "data"
            found.append(inner)
            if lib.archive_entry_is_encrypted(entry):
                out["encrypted"] = True
                continue
            try:
                self._content(a, inner, depth, out, f"{path}{inner}")
            except (Stop, MemoryError):
                out["archive"] = True
                out["files"] += [path + n for n in found]
                raise
        if lib.archive_read_has_encrypted_entries(a) > 0 or why == "encrypted":
            out["encrypted"], why = True, None
        if why is not None and not found and not data.startswith(MAGIC) and not NAMES.search(name):
            return  # only looked like an archive: text that begins with "BZh", a PDF with "PK"
        document = OFFICE.search(name) is not None and bool(
            found and ("[Content_Types].xml" in found or found[0] == "mimetype"))
        if document and depth == 1:
            out["document"] = True
        out["archive"] = True
        out["partial"] = out["partial"] or why
        if not document or depth == 1:  # a docx in a zip is one file for the reader, not ten
            out["files"] += [path + n for n in found]

    def _content(self, a, inner: str, depth: int, out: dict, path: str) -> None:
        """Contents of one file: to clamd; an archive is opened as well.

        Above the size limit nothing more is unpacked, the names are still listed: a big file put first
        must not hide a dangerous one behind it."""
        if self.bytes_left < 0:
            out["partial"] = out["partial"] or "size"
            return
        scan = Clamd(self.clamd, self.end - time.monotonic()) if self.clamd and not out["virus"] else None
        keep = bytearray()
        try:
            while True:
                self._tick()
                n = self.lib.archive_read_data(a, self.buf, CHUNK)
                if n == 0:
                    break
                if n < 0:
                    why = self._error(a)
                    if why == "encrypted":
                        out["encrypted"] = True
                    else:
                        out["partial"] = out["partial"] or why
                    return
                self.bytes_left -= n
                if self.bytes_left < 0:
                    out["partial"] = out["partial"] or "size"
                    return
                piece = self.buf.raw[:n]
                if scan:
                    scan.send(piece)
                keep += piece  # the end of the file may make it a zip; all of it is within the size limit
            if scan and keep:
                found = scan.verdict()
                if found.startswith("Heuristics.Limits.Exceeded"):
                    out["partial"] = out["partial"] or "size"
                elif found:
                    out["virus"] = {"name": found, "file": path}
        finally:
            if scan:
                scan.close()
        if keep:
            data = bytes(keep)
            del keep
            self.open(inner, data, depth + 1, out, path + "/")

    def _error(self, a) -> str:
        """Why the archive cannot be read further, as a word the console knows."""
        said = (self.lib.archive_error_string(a) or b"").decode("latin-1").lower()
        if "encrypt" in said or "passphrase" in said or "password" in said:
            return "encrypted"
        return "memory" if "memory" in said else "format"


def limit(job: dict) -> None:
    try:
        import resource
    except ImportError:  # Windows: tests only
        return
    import locale

    for name in ("C.UTF-8", "C.utf8"):  # names of the files: libarchive asks the locale
        try:
            locale.setlocale(locale.LC_CTYPE, name)
            break
        except locale.Error:
            pass
    resource.setrlimit(resource.RLIMIT_AS, (job["memory"], job["memory"]))
    resource.setrlimit(resource.RLIMIT_CPU, (int(job["seconds"]) + 5, int(job["seconds"]) + 10))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))


def main() -> int:
    stdin = sys.stdin.buffer
    job = json.loads(stdin.readline())
    limit(job)
    reader = Reader(job)
    answer: dict = {"items": [], "clamd_error": None}
    for it in job["items"]:
        data = stdin.read(it["size"])
        try:
            answer["items"].append(reader.item(it["name"], data))
        except ClamdDown as exc:
            answer["clamd_error"] = str(exc)
            break
    sys.stdout.write(json.dumps(answer))
    return 0


if __name__ == "__main__":
    sys.exit(main())
