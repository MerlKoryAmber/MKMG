"""Opens archives in a process of its own (ADR-0023); started by ``gw.mail.archive``, standard library only.

stdin: one line of JSON ``{"items": [{"name", "size"}], "files", "depth", "bytes", "seconds", "memory",
"clamd": [host, port] or null, "macros": look for macros in documents and for nothing else (ADR-0033)}``, then
the bytes of the items one after another. stdout: one line of JSON for each item as soon as it is done
(``blank``, ``no_macros``) or ``{"clamd_error"}``: a crash on one of them does not take away what was found in
the others.

Whatever a hostile archive does to the C library happens here: this process has limits of time and memory,
writes no files and starts no programs. Contents go to clamd in pieces and are never stored.
"""

# [RULE-EXCEPTION: 400 lines] one file: it runs alone with "python -I", without the package
from __future__ import annotations

import contextlib
import ctypes as C
import importlib.util
import io
import json
import re
import socket
import struct
import sys
import time
import zipfile
from pathlib import Path


def _beside(name: str):
    """A module next to this file: with "python -I" neither the package nor the folder can be imported."""
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


office = _beside("office_macros")

CHUNK = 64 * 1024
EOF, WARN = 1, -20
RAW, ZIP, ISO = 0x90000, 0x50000, 0x40000  # archive_format(): the family of the format
FORMATS = ("zip", "7zip", "rar", "rar5", "tar", "gnutar", "cab", "iso9660", "lha")
# never "all": grzip, lrzip and lzop start external programs
FILTERS = ("gzip", "bzip2", "xz", "lzma", "zstd", "lz4", "compress", "lzip")
PACKED = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ\0", b"\x5d\x00\x00", b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18",
          b"\x1f\x9d", b"LZIP")
MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"PK00", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07",
         b"MSCF")
UNREADABLE = (b"vhdxfile", b"MSWIM\0\0\0", b"conectix")  # disk images Windows opens and we do not
ZIP_END = b"PK\x05\x06"
# {extension: (families of the format, what else in the data says such an archive is in it)}
CLAIMS = {"rar": ((0xd0000, 0x100000), b"Rar!\x1a\x07"), "7z": ((0xe0000,), b"7z\xbc\xaf\x27\x1c"),
          "tar": ((0x30000,), b"ustar"), "cab": ((0xc0000,), b"MSCF"), "iso": ((ISO,), b"CD001")}
ISO_AT, HEAD, TAIL = 0x8001, 0x8001 + 5, 65557  # bytes looked at: the start, the end
# a file with such a name that cannot be opened is reported as not checked, not as "no archive"
NAMES = re.compile(r"\.(zipx?|7z|rar|r\d\d|ace|arj|cab|t?gz|t?bz2?|t?xz|zst|lz|lz4|lzh|lha|iso|img|tar|z"
                   r"|vhdx?|wim|cpio|xar|z\d\d|(zip|7z|rar|tar|gz)\.\d{3})$", re.I)
OFFICE = re.compile(r"\.(do[ct][xm]|xl[st][xmb]|xlam|pp[tsa][xm]|od[tspgf]|ot[tsp]|vs[dst][xm]|xps|oxps)$",
                    re.I)
ODF = (b"application/vnd.oasis.opendocument", b"application/vnd.sun.xml.")  # the second: OpenOffice 1
PACKED_NAME = re.compile(r"\.(gz|bz2?|xz|lzma|zst|lz4|lz|z)$", re.I)
TAR_NAME = re.compile(r"\.(tgz|tbz2?|txz)$", re.I)
# what a document consists of; with anything else inside it is shown and checked like any other archive
PARTS = re.compile(r"(^|/)[^./]*$|\.(xml|rels|rdf|png|jpe?g|jfif|gif|bmp|tiff?|emf|wmf|emz|wmz|svg|wdp|bin"
                   r"|vml|odttf|ttf|fntdata|ico|mp3|mp4|m4a|wav|wmv|avi|mov|docx|xlsx|pptx"
                   r"|fdseq|fdoc|fpage|dict|psmdcp|sigs|css|data)$",
                   re.I)


def blank() -> dict:
    """The answer about one item, nothing found yet."""
    return {"archive": False, "document": False, "files": [], "encrypted": False, "partial": None,
            "virus": None}


def no_macros() -> dict:
    """The answer of a search for macros: is it a document, are there any, why not all of it was seen."""
    return {"office": False, "macros": False, "unseen": None}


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
            ("archive_format", C.c_int, [C.c_void_p]),
            ("archive_error_string", C.c_char_p, [C.c_void_p]),
            ("archive_entry_pathname_w", C.c_wchar_p, [C.c_void_p]),
            ("archive_entry_pathname", C.c_char_p, [C.c_void_p]),
            ("archive_entry_filetype", C.c_uint, [C.c_void_p]),
            ("archive_entry_is_encrypted", C.c_int, [C.c_void_p])):
        f = getattr(lib, name)
        f.restype, f.argtypes = res, args
    return lib


def is_old_tar(block: bytes) -> bool:
    """A tar without the word "ustar" is known by the checksum of its first header only."""
    try:
        said = int(block[148:156].strip(b" \0"), 8)
    except ValueError:
        return False
    rest = block[:148] + b" " * 8 + block[156:]
    signed = sum(b - 256 if b > 127 else b for b in rest)  # some programs added signed bytes
    return len(block) == 512 and said > 0 and said in (sum(rest), signed)


def is_archive(head: bytes, tail: bytes) -> bool:
    return (head.startswith(MAGIC) or head.startswith(PACKED) or head.startswith(UNREADABLE)
            or head[257:262] == b"ustar" or is_old_tar(head[:512])
            or head[ISO_AT:ISO_AT + 5] == b"CD001"
            or re.match(rb"..-lh[0-9dsz]-", head[:7], re.S) is not None
            or tail[-512:].startswith(b"conectix") or ZIP_END in tail)  # a zip behind other data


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

    def __init__(self, addr, end: float):
        self.end = end
        with self.errors():
            self.sock = socket.create_connection(tuple(addr), timeout=max(end - time.monotonic(), 0.1))
        try:
            self.write(b"zINSTREAM\0")
        except BaseException:
            self.sock.close()
            raise

    @contextlib.contextmanager
    def errors(self):
        try:
            yield
        except TimeoutError as exc:
            raise Stop("time") from exc
        except OSError as exc:
            raise ClamdDown(f"clamd: {exc}") from exc

    def write(self, data: bytes) -> None:
        with self.errors():
            self.sock.settimeout(max(self.end - time.monotonic(), 0.1))  # what is left, not the whole again
            self.sock.sendall(data)

    def send(self, data: bytes) -> None:
        self.write(struct.pack("!I", len(data)) + data)

    def verdict(self) -> str:
        self.write(struct.pack("!I", 0))
        out = b""
        with self.errors():
            self.sock.settimeout(max(self.end - time.monotonic(), 0.1))
            while part := self.sock.recv(4096):
                out += part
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
        self.max_files = self.files_left = job["files"]
        self.max_depth, self.bytes_left = job["depth"], job["bytes"]
        self.known: set[str] = set()  # every name seen inside the item, the ones not listed too
        self.end = time.monotonic() + job["seconds"]
        self.clamd = job.get("clamd")
        self.macros, self.office = job.get("macros", False), False
        self.odf: dict[str, set[str]] = {}  # path of a zip → what was seen in it: "odf", "macro"
        self.buf = C.create_string_buffer(CHUNK)

    def item(self, name: str, data: bytes) -> dict:
        out = blank()
        self.known = set()
        try:
            self.open(name, data, 1, out, "")
        except Stop as exc:
            out["archive"], out["partial"] = True, str(exc)
        except MemoryError:
            out["archive"], out["partial"] = True, "memory"
        return out

    def macros_in(self, name: str, data: bytes) -> dict:
        """A search of its own, after the archives: whatever a document does to it, what is said about
        archives and viruses stays."""
        self.office, self.odf, answer, out = False, {}, no_macros(), blank()
        try:
            self.open(name, data, 1, out, "")
        except office.Found:
            return {**answer, "office": True, "macros": True}
        except Stop as exc:
            out["partial"] = str(exc)
        except MemoryError:
            out["partial"] = "memory"
        except Exception:  # noqa: BLE001 — a mistake of ours is "not checked", not a reason to start again
            out["partial"] = "failed"
        # whatever the names in it are: a document may be in what was not seen
        return {**answer, "office": self.office,
                "unseen": "encrypted" if out["encrypted"] else out["partial"]}

    def _tick(self) -> None:
        if time.monotonic() >= self.end:
            raise Stop("time")

    def open(self, name: str, data: bytes, depth: int, out: dict, path: str) -> None:
        """List and scan one archive; the archives in it too, up to the depth limit."""
        self._tick()
        if self.macros:
            self._office(name, data, depth, out, path)
        if not is_archive(data[:HEAD], data[-TAIL:]):
            if NAMES.search(name):
                out["archive"] = True
                out["partial"] = out["partial"] or "format"
            return
        if data.startswith(UNREADABLE) or data[-512:].startswith(b"conectix"):
            out["archive"], out["partial"] = True, out["partial"] or "format"
            return
        if depth > self.max_depth:
            out["partial"] = out["partial"] or "depth"  # the files next to it are still looked at
            return
        before = self.files_left, self.bytes_left
        family = self._pass(name, data, depth, out, path, FORMATS)
        if ZIP_END in data[-TAIL:]:
            if family != ZIP:  # glued behind another archive
                self._again(name, data, depth, out, path, ("zip",))
            self._directory(data, out, path, family == ZIP)
        if family == ISO:  # the names Windows shows, when there are others for Unix
            # the contents again too: one name may stand for two files; the limits count the disk once
            spent = self.files_left, self.bytes_left
            self.files_left, self.bytes_left = before
            self._again(name, data, depth, out, path, ("iso9660",), b"iso9660:!rockridge")
            self.files_left, self.bytes_left = min(spent[0], self.files_left), min(spent[1], self.bytes_left)
        families, mark = CLAIMS.get(name.rpartition(".")[2].lower(), ((family,), b""))
        if family not in families and data.find(mark, 1) > 0:  # a program for that format may look further in
            out["archive"], out["partial"] = True, out["partial"] or "format"
        disk = data[ISO_AT - 1:ISO_AT - 1 + 32 * 2048]
        if disk[1:6] == b"CD001" and (family != ISO or b"NSR0" in disk):  # not read, or a UDF tree too
            out["archive"], out["partial"] = True, out["partial"] or "format"

    def _office(self, name: str, data: bytes, depth: int, out: dict, path: str) -> None:
        """Macros in a document that is not a zip, and in what is embedded in it."""
        document, why, inner = office.scan(name, data, self._tick)
        self.office = self.office or document
        for part, known in (("mimetype", data.startswith(ODF)), ("META-INF/manifest.xml", ODF[0] in data)):
            if known and path.endswith(part + "/"):
                self._part(path.removesuffix(part + "/"), "odf")
        if name.rpartition("/")[2].lower() == "manifest.xml" and b"encryption-data" in data:
            why = "encrypted"  # ODF: the parts are encrypted one by one, the zip knows nothing of it
        for n, blob in enumerate(inner):
            self.bytes_left -= len(blob)
            if depth >= self.max_depth or self.bytes_left < 0:
                why = why or ("size" if self.bytes_left < 0 else "depth")
                break
            self.open("", blob, depth + 1, out, f"{path}\0{n}/")  # a path of its own: no name has a zero
        out["partial"] = out["partial"] or why

    def _part(self, path: str, what: str) -> None:
        """Something seen in the zip at ``path``: that it is an ODF document, that it has Basic or scripts."""
        seen = self.odf.setdefault(path, set())
        seen.add(what)
        self.office = self.office or what == "odf"
        if {"odf", "macro"} <= seen:
            raise office.Found

    def _again(self, name: str, data: bytes, depth: int, out: dict, path: str, formats: tuple,
               options: bytes = b"") -> None:
        """Another reading of the same data; only what it adds counts."""
        known = self._ends()
        more = {**out, "files": []}
        try:
            self._pass(name, data, depth, more, path, formats, options)
        finally:
            new = [n for n in more["files"] if n not in known]
            out.update({k: more[k] for k in ("archive", "encrypted", "partial", "virus")})
            out["files"] += [n for n in new if n not in out["files"]]

    def _ends(self) -> set[str]:
        """Names seen so far, whatever archive inside this one they were in."""
        return {n[i:] for n in self.known for i in [0, *(m.end() for m in re.finditer("/", n))]}

    def _directory(self, data: bytes, out: dict, path: str, read: bool) -> None:
        """Compare with the central directory of the zip: programs show the names in it, libarchive those next
        to the contents. A name only the directory has is a file whose contents nobody has seen."""
        names, hidden = directory(data)
        if names is None:
            if read:
                out["partial"] = out["partial"] or "format"
            return
        if len(names) > self.max_files:
            names, out["partial"] = names[:self.max_files], out["partial"] or "files"
        ends = self._ends()
        new = [n for n in dict.fromkeys(names) if n not in ends]
        if new or hidden:
            out["archive"], out["document"] = True, out["document"] and not new
            out["partial"] = out["partial"] or "format"
            out["files"] += [path + n for n in new]

    def _pass(self, name: str, data: bytes, depth: int, out: dict, path: str, formats: tuple,
              options: bytes = b"") -> int:
        """One reading of the data; returns the family of the format it was."""
        lib = self.lib
        a = lib.archive_read_new()
        try:
            for kind, names in (("filter", FILTERS), ("format", formats)):
                for n in names:
                    f = getattr(lib, f"archive_read_support_{kind}_{n}", None)
                    if f is not None:
                        f.argtypes = [C.c_void_p]
                        f(a)
            if options:
                lib.archive_read_set_options.argtypes = [C.c_void_p, C.c_char_p]
                lib.archive_read_set_options(a, options)
            packed = data.startswith(PACKED) and formats is FORMATS
            if packed:  # one compressed file without an archive around it
                lib.archive_read_support_format_raw.argtypes = [C.c_void_p]
                lib.archive_read_support_format_raw(a)
            self._entries(a, name, data, depth, out, path, formats is not FORMATS)
            return lib.archive_format(a) & 0xff0000
        finally:
            lib.archive_read_free(a)

    def _entries(self, a, name: str, data: bytes, depth: int, out: dict, path: str, again: bool) -> None:
        lib = self.lib
        found: list[str] = []
        entry = C.c_void_p()
        why, opened, single = None, False, False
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
            opened = True
            single = lib.archive_format(a) & 0xff0000 == RAW
            if single and not lib.archive_filter_code(a, 0):  # taken as it is: not compressed at all
                if NAMES.search(name):
                    out["archive"], out["partial"] = True, out["partial"] or "format"
                return
            if self.files_left <= 0:
                out["archive"] = True
                out["files"] += [path + n for n in found]
                raise Stop("files")
            self.files_left -= 1
            folder = lib.archive_entry_filetype(entry) & 0o170000 == 0o040000
            wide = lib.archive_entry_pathname_w(entry)
            inner = clean(wide if wide else text(lib.archive_entry_pathname(entry) or b"?"))
            if single:  # programs name the file after the archive or as its header says: both count
                own = clean(TAR_NAME.sub(".tar", PACKED_NAME.sub("", name))).rpartition("/")[2] or "data"
                if inner in ("data", own):
                    inner = own
                else:
                    found.append(own)
            if folder:  # a "folder" with contents is a file that hides
                inner = inner.rstrip("/")
            else:
                found.append(inner)
            if self.macros:
                self.office = self.office or inner.lower() == office.TYPES
                if office.ODF_MACRO.match(inner):
                    self._part(path, "macro")
                if inner == "encrypted-package":  # ODF as a whole behind a password
                    out["partial"] = out["partial"] or "encrypted"
            if lib.archive_entry_is_encrypted(entry):
                out["encrypted"] = True
                continue
            try:
                if self._content(a, inner, depth, out, f"{path}{inner}") and folder:
                    found.append(inner)
            except (Stop, MemoryError):
                out["archive"] = True
                out["files"] += [path + n for n in found]
                raise
        # never asked when no format was recognised: the library may crash on that
        if why == "encrypted" or (lib.archive_format(a) and lib.archive_read_has_encrypted_entries(a) > 0):
            out["encrypted"], why = True, None
            out["archive"] = True
        if again and not found:
            return
        if not opened and why is None and not out["encrypted"] and not data.startswith(ZIP_END):
            why = "format"  # the library saw its end at once: nothing was read, that is not "clean"
        self.known |= {path + n for n in found}
        if why is not None and not found and not data.startswith(MAGIC) and not NAMES.search(name):
            return  # only looked like an archive: text that begins with "BZh", a PDF with "PK"
        document = OFFICE.search(name) is not None and bool(
            found and ("[Content_Types].xml" in found or found[0] == "mimetype")
            and all(PARTS.search(n) for n in [*found, *out["files"]]))
        if document and depth == 1:
            out["document"] = True
        out["archive"] = True
        out["partial"] = out["partial"] or why
        if not document or depth == 1:  # a docx in a zip is one file for the reader, not ten
            out["files"] += [path + n for n in found]

    def _content(self, a, inner: str, depth: int, out: dict, path: str) -> bool:
        """Contents of one file: to clamd; an archive is opened as well. Returns whether there were any.

        Above the size limit nothing more is unpacked, the names are still listed: a big file put first
        must not hide a dangerous one behind it."""
        if self.bytes_left < 0:
            out["partial"] = out["partial"] or "size"
            return False
        scan = Clamd(self.clamd, self.end) if self.clamd and not out["virus"] else None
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
                    return True
                self.bytes_left -= n
                if self.bytes_left < 0:
                    out["partial"] = out["partial"] or "size"
                    return True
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
            return True
        return False

    def _error(self, a) -> str:
        """Why the archive cannot be read further, as a word the console knows."""
        said = (self.lib.archive_error_string(a) or b"").decode("latin-1").lower()
        if "encrypt" in said or "passphrase" in said or "password" in said:
            return "encrypted"
        return "memory" if "memory" in said else "format"


def shown(i: zipfile.ZipInfo) -> list[str]:
    """Names of one zip entry. Next to the old name there may be a Unicode one (field 0x7075, Python takes it
    itself): the old one is then a poor copy, and counts only when it promises another type of file."""
    raw = i.orig_filename.partition("\0")[0]
    old = clean(raw if i.flag_bits & 0x800 else text(raw.encode("cp437", "replace")))
    if i.filename in (raw, raw.replace("\\", "/")):
        return [old]
    new = clean(i.filename)
    kinds = [n.rpartition(".")[2].lower() for n in (old, new)]
    return [new, old] if kinds[0] != kinds[1] and kinds[0].isascii() and kinds[0].isalnum() else [new]


def directory(data: bytes) -> tuple[list[str] | None, bool]:
    """(names in the central directory of a zip, None: cannot be read; is there a folder with contents)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            items = z.infolist()
        folders = [i for i in items if i.filename.endswith("/") or i.external_attr & 0x10
                   or i.external_attr >> 28 == 4]
        empty = {id(i) for i in folders if i.filename.endswith("/")
                 or (i.file_size == 0 and i.compress_size <= 2)}
        names = [n for i in items if id(i) not in empty for n in shown(i)]
        return names, any(i.file_size for i in folders)
    except Exception:  # noqa: BLE001 — whatever is wrong with it
        return None, False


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
    with contextlib.suppress(OSError), open("/proc/self/oom_score_adj", "w") as f:
        f.write("1000")  # short of memory: the kernel ends this process, not the database
    resource.setrlimit(resource.RLIMIT_AS, (job["memory"], job["memory"]))
    resource.setrlimit(resource.RLIMIT_CPU, (int(job["seconds"]) + 5, int(job["seconds"]) + 10))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))


def main() -> int:
    stdin = sys.stdin.buffer
    job = json.loads(stdin.readline())
    limit(job)
    reader = Reader(job)
    for it in job["items"]:
        data = stdin.read(it["size"])
        try:
            answer = (reader.macros_in if reader.macros else reader.item)(it["name"], data)
        except ClamdDown as exc:
            answer = {"clamd_error": str(exc)}
        sys.stdout.write(json.dumps(answer) + "\n")
        sys.stdout.flush()
        if "clamd_error" in answer:
            break
    return 0


if __name__ == "__main__":
    sys.exit(main())
