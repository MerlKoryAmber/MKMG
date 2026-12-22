"""Archives among the attachments (ADR-0023): what is inside, a password, what could not be checked.

The verdict ``archive``: ``none`` (no archives), ``clean`` (all were opened), ``encrypted`` (a password),
``partial`` (damaged, unknown format, a limit). The filter only records it; rules decide (What objects
``archive_filename``, ``archive_dangerous``, ``archive_encrypted``, ``archive_partial``).

ClamAV opens archives too, but answers "OK" for some it cannot read (zip64, LZMA). So the files inside go to
it once more, unpacked: a virus found there is a virus of the message, and what could not be unpacked makes
the antivirus verdict ``partial`` instead of ``clean`` (a password too). Trouble with an archive never
delays the message; only a clamd that does not answer does, as in the antivirus check itself.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from subprocess import TimeoutExpired
from subprocess import run as start

from gw.mail import scanners
from gw.mail.archive_worker import HEAD, NAMES, TAIL, clean, is_archive
from gw.mail.scanners import CheckUnavailable, Result
from gw.rules import facts as F

WORKER = Path(__file__).with_name("archive_worker.py")
MB = 1024 * 1024
BASE_MEMORY = 512 * MB
SHOWN = 1900  # characters of the detail (the verdict keeps 2000)


@dataclass(frozen=True)
class Limits:
    files: int = 1000
    depth: int = 5
    unpacked: int = 200 * MB
    seconds: float = 30.0


def _attachments(raw: bytes) -> dict[str, tuple[str, bytes]]:
    """{key: (name, contents)} of what may be an archive; the same file attached twice is opened once."""
    out: dict[str, tuple[str, bytes]] = {}
    for part in F.parse(raw).walk():
        if part.is_multipart() or (att := F.attachments_of_part(part)) is None:
            continue
        data = F.payload(part)
        if data and (is_archive(data[:HEAD], data[-TAIL:]) or NAMES.search(att.filename)):
            out.setdefault(F.key_of(att.filename, data), (att.filename, data))
    return out


def _worker(job: dict, data: list[bytes], timeout: float) -> dict:
    done = start([sys.executable, "-I", str(WORKER)],
                 input=json.dumps(job).encode() + b"\n" + b"".join(data),
                 capture_output=True, timeout=timeout, check=False)
    if done.returncode != 0:
        raise ValueError(f"exit {done.returncode}: {done.stderr[-200:].decode('utf-8', 'replace')}")
    return json.loads(done.stdout)


def inspect(raw: bytes, limits: Limits, antivirus: Result | None,
            clamd: tuple[str, int] | None = None, run: Callable = _worker) -> tuple[Result, Result | None]:
    """(verdict ``archive``, the antivirus verdict with what was found inside).

    ``antivirus`` clean or partial: the contents are scanned; None, a virus or a check that is off: listed
    only."""
    try:
        found = _attachments(raw)
    except Exception as exc:  # noqa: BLE001 — a broken structure is the business of the MIME check
        return Result("archive", "partial", detail=f"structure: {type(exc).__name__}"), antivirus
    if not found:
        return Result("archive", "none"), antivirus
    scan = antivirus is not None and antivirus.result in ("clean", "partial")
    size = sum(len(d) for _n, d in found.values())
    job = {"items": [{"name": n, "size": len(d)} for n, d in found.values()], "files": limits.files,
           "depth": limits.depth, "bytes": limits.unpacked, "seconds": limits.seconds,
           "memory": BASE_MEMORY + 2 * size + 2 * limits.unpacked,
           "clamd": list(clamd or scanners.CLAMD) if scan else None}
    try:
        answer = run(job, [d for _n, d in found.values()], limits.seconds + 5)
        if answer["clamd_error"]:
            raise CheckUnavailable(answer["clamd_error"])
        items = answer["items"]
        if len(items) != len(found):
            raise ValueError("incomplete answer")
    except CheckUnavailable:
        raise
    except Exception as exc:  # noqa: BLE001 — a crash or a hang in the library: the message goes on, marked
        why = "time" if isinstance(exc, TimeoutExpired) else "failed"
        items = [{"archive": True, "document": False, "files": [], "encrypted": False, "partial": why,
                  "virus": None} for _ in found]
    return _verdict(found, items, antivirus, scan)


def _verdict(found: dict[str, tuple[str, bytes]], items: list[dict], antivirus: Result | None,
             scanned: bool) -> tuple[Result, Result | None]:
    archives: dict[str, F.Archive] = {}
    notes = []
    virus = next((i["virus"] for i in items if i["virus"]), None)
    unseen = any(i["partial"] or i["encrypted"] for i in items)
    for (key, (name, _data)), i in zip(found.items(), items, strict=True):
        if not i["archive"] or (i["document"] and not i["encrypted"] and not i["partial"]):
            continue  # docx and the like are archives only for the library
        archives[key] = F.Archive(tuple(i["files"]), bool(i["encrypted"]), bool(i["partial"]))
        marks = ["password"] if i["encrypted"] else []
        if i["partial"]:
            marks.append(f"not checked in full: {i['partial']}")
        shown = clean(name) or "(no name)"
        head = f"{shown} [{'; '.join(marks)}]" if marks else shown
        notes.append(f"{head}: {', '.join(i['files']) or '-'}")
    if virus:
        notes.insert(0, f"virus {virus['name']} in {virus['file']}")
    detail = " | ".join(notes)
    result = ("encrypted" if any(a.encrypted for a in archives.values())
              else "partial" if any(a.partial for a in archives.values())
              else "clean" if archives else "none")
    if len(detail) > SHOWN:
        detail = detail[:SHOWN] + "…"
    verdict = Result("archive", result, detail=detail or None, data=archives)
    if scanned and virus:
        antivirus = Result("antivirus", "virus", detail=virus["name"])
    elif scanned and unseen and antivirus.result == "clean":
        antivirus = replace(antivirus, result="partial", detail="an archive could not be checked in full")
    return verdict, antivirus
