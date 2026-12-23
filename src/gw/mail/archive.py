"""Archives among the attachments (ADR-0023): what is inside, a password, what could not be checked.

The verdict ``archive``: ``no_archive``, ``clean`` (all were opened), ``encrypted`` (a password),
``partial`` (damaged, unknown format, a limit). The filter only records it; rules decide (What objects
``archive_filename``, ``archive_dangerous``, ``archive_encrypted``, ``archive_partial``).

ClamAV opens archives too, but answers "OK" for some it cannot read (zip64, LZMA). So the files inside go to
it once more, unpacked: a virus found there is a virus of the message, and what could not be unpacked makes
the antivirus verdict ``partial`` instead of ``clean`` (a password too). Trouble with an archive never
delays the message; only a clamd that refuses to answer does, as in the antivirus check itself (one that is
slow only uses up the time limit: ``partial``).

A second run of that process looks for macros in Office documents, also in archives and in one another
(ADR-0033): apart, so that no document can take the time or the answers of the archive check.
The verdict ``macros``: ``no_documents``, ``no_macros``, ``found``, ``partial`` (password, damage, limit).
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from subprocess import TimeoutExpired
from subprocess import run as start

from gw.mail import office_macros, scanners
from gw.mail.archive_worker import HEAD, NAMES, TAIL, blank, clean, is_archive, no_macros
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


def _attachments(raw: bytes, macros: bool) -> dict[str, tuple[str, bytes, bool]]:
    """{key: (name, contents, may be an archive)} of what has to be opened, each file once."""
    out: dict[str, tuple[str, bytes, bool]] = {}
    for part in F.parse(raw).walk():
        if part.is_multipart() or (att := F.attachments_of_part(part)) is None:
            continue
        data = F.payload(part)
        if not data:
            continue
        packed = is_archive(data[:HEAD], data[-TAIL:]) or NAMES.search(att.filename) is not None
        if packed or (macros and office_macros.wanted(data)):
            out.setdefault(F.key_of(att.filename, data), (att.filename, data, packed))
    return out


def _worker(job: dict, data: list[bytes], timeout: float) -> tuple[list[dict], str | None]:
    """(answers, one per item, as far as it came; why it did not come to the end)."""
    why = None
    try:
        done = start([sys.executable, "-I", str(WORKER)],
                     input=json.dumps(job).encode() + b"\n" + b"".join(data),
                     capture_output=True, timeout=timeout, check=False)
        said = done.stdout
        if done.returncode != 0:
            why = "failed"
    except TimeoutExpired as exc:
        said, why = exc.stdout or b"", "time"
    return [json.loads(x) for x in said.split(b"\n")[:-1]], why


def _open(job: dict, found: dict[str, tuple[str, bytes, bool]], run: Callable,
          lost: Callable[[str], dict]) -> list[dict]:
    """Answers for every item. A crash costs the item it happened on: a new process takes the rest."""
    out: list[dict] = []
    data = [d for _n, d, _p in found.values()]
    job = {**job, "items": [{"name": n, "size": len(d)} for n, d, _p in found.values()]}
    end = time.monotonic() + job["seconds"]
    while len(out) < len(data):
        left = end - time.monotonic()
        try:
            got, why = run({**job, "items": job["items"][len(out):], "seconds": max(left, 0)},
                           data[len(out):], max(left, 0) + 5)
        except Exception:  # noqa: BLE001 — it could not even be started, or answered nonsense
            got, why = [], "failed"
        if got and "clamd_error" in got[-1]:
            raise CheckUnavailable(got[-1]["clamd_error"])
        out += got
        if len(out) < len(data):
            why = why or "failed"
            rest = len(data) - len(out) if why == "time" or time.monotonic() >= end else 1
            out += [lost(why) for _ in range(rest)]
    return out


def inspect(raw: bytes, limits: Limits, antivirus: Result | None,
            clamd: tuple[str, int] | None = None, run: Callable = _worker) -> tuple[Result, Result | None]:
    """``examine`` without the macros."""
    return examine(raw, limits, antivirus, clamd, run)[:2]


def examine(raw: bytes, limits: Limits, antivirus: Result | None, clamd: tuple[str, int] | None = None,
            run: Callable = _worker, archives: bool = True,
            macros: bool = False) -> tuple[Result, Result | None, Result]:
    """(verdict ``archive``, the antivirus verdict with what was found inside, verdict ``macros``).

    ``antivirus`` clean or partial: the contents are scanned; None, a virus or a check that is off: listed
    only. ``archives``, ``macros``: which of the two checks are on. What the rules need about every attachment
    is in ``data`` of the verdict ``archive``, also when that check is off."""
    scan = archives and antivirus is not None and antivirus.result in ("clean", "partial")
    verdict = Result("archive", "no_archive") if archives else Result("archive", "not_checked",
                                                                      detail="switched off")
    said = Result("macros", "no_documents") if macros else Result("macros", "not_checked",
                                                                  detail="switched off")
    try:
        found = _attachments(raw, macros)
    except Exception as exc:  # noqa: BLE001 — a broken structure is the business of the MIME check
        if scan:
            antivirus = _unseen(antivirus)
        broken = {"result": "partial", "detail": f"structure: {type(exc).__name__}"}
        return (replace(verdict, **broken) if archives else verdict, antivirus,
                replace(said, **broken) if macros else said)
    end = time.monotonic() + limits.seconds
    size = sum(len(d) for _n, d, _p in found.values())
    job = {"files": limits.files, "depth": limits.depth, "bytes": limits.unpacked, "seconds": limits.seconds,
           "memory": BASE_MEMORY + 2 * size + 2 * limits.unpacked}
    packed = {key: f for key, f in found.items() if f[2]}
    if archives and packed:
        items = _open({**job, "clamd": list(clamd or scanners.CLAMD) if scan else None}, packed, run, _lost)
        verdict, antivirus = _verdict(packed, items, antivirus, scan)
    if macros and found:  # a run of its own on the time that is left: the two verdicts above are settled
        job |= {"macros": True, "seconds": max(end - time.monotonic(), 0)}
        items = _open(job, found, run, _lost_macros)
        said, about = _macros(found, items)
        data = dict(verdict.data or {})
        for key, (there, unseen) in about.items():
            data[key] = replace(data.get(key, F.Archive()), macros=there, macros_unseen=unseen)
        verdict = replace(verdict, data=data)
    return verdict, antivirus, said


def _lost(why: str) -> dict:
    return {**blank(), "archive": True, "partial": why}


def _lost_macros(why: str) -> dict:
    return {**no_macros(), "unseen": why}


def _macros(found: dict[str, tuple[str, bytes, bool]],
            items: list[dict]) -> tuple[Result, dict[str, tuple[bool, bool]]]:
    """(the verdict, {key of an attachment: (it has macros, not everything in it was seen)})."""
    about, notes = {}, []
    for (key, (name, _data, _p)), i in zip(found.items(), items, strict=True):
        why = i["unseen"]
        if not i["macros"] and not why:
            continue
        about[key] = (bool(i["macros"]), not i["macros"])
        shown = clean(name) or "(no name)"
        notes.append(shown if i["macros"] else
                     f"{shown} [{'password' if why == 'encrypted' else f'not checked in full: {why}'}]")
    result = ("found" if any(m for m, _u in about.values()) else "partial" if about
              else "no_macros" if any(i["office"] for i in items) else "no_documents")
    detail = " | ".join(notes)
    if len(detail) > SHOWN:
        detail = detail[:SHOWN] + "…"
    return Result("macros", result, detail=detail or None), about


def _verdict(found: dict[str, tuple[str, bytes, bool]], items: list[dict], antivirus: Result | None,
             scanned: bool) -> tuple[Result, Result | None]:
    archives: dict[str, F.Archive] = {}
    notes = []
    virus = next((i["virus"] for i in items if i["virus"]), None)
    unseen = any(i["partial"] or i["encrypted"] for i in items)
    for (key, (name, _data, _p)), i in zip(found.items(), items, strict=True):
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
              else "clean" if archives else "no_archive")
    if len(detail) > SHOWN:
        detail = detail[:SHOWN] + "…"
    verdict = Result("archive", result, detail=detail or None, data=archives)
    if scanned and virus:
        antivirus = Result("antivirus", "virus", detail=virus["name"])
    elif scanned and unseen:
        antivirus = _unseen(antivirus)
    return verdict, antivirus


def _unseen(antivirus: Result) -> Result:
    if antivirus.result != "clean":
        return antivirus
    return replace(antivirus, result="partial", detail="an archive could not be checked in full")
