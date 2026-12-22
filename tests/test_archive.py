"""ADR-0023: archives — the worker over libarchive, the verdicts, the rule objects, settings and console."""

from __future__ import annotations

import base64
import bz2
import contextlib
import gzip
import io
import lzma
import socket
import struct
import sys
import tarfile
import threading
import zipfile

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from console_support import add_users, csrf, login, make_client
from gw.db.models import Message, Verdict
from gw.db.models_rules import ObjectGroup, QuarantineItem, Rule
from gw.mail import archive, archive_worker, checks, scanners
from gw.mail.scanners import CheckUnavailable, Result
from gw.rules import facts as F
from gw.rules import objects, store
from gw.settings import SettingsService
from rules_support import decide, env, run, services

try:
    archive_worker.library()
except OSError:
    pytest.skip("libarchive is not installed", allow_module_level=True)

VIRUS = b"claude-test-virus"  # what the fake clamd below calls a virus
CLEAN = Result("antivirus", "clean")


def zipped(items, method=zipfile.ZIP_DEFLATED, zip64=False):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as z:
        for name, data in items:
            with z.open(name, "w", force_zip64=zip64) as f:
                f.write(data)
    return out.getvalue()


def locked(data):
    """The same zip with the password flag set on its first file."""
    b = bytearray(data)
    b[6] |= 1
    b[b.find(b"PK\x01\x02") + 8] |= 1
    return bytes(b)


def tarred(name, data):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return out.getvalue()


def message(*files):
    parts = "".join(
        f'--b\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename="{n}"\n'
        f"Content-Transfer-Encoding: base64\n\n{base64.encodebytes(d).decode()}\n" for n, d in files)
    return (f'From: a@example.org\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b"\n\n'
            f"--b\nContent-Type: text/plain\n\nhello\n{parts}--b--\n").encode()


def look(name, data, antivirus=None, clamd=None, **limits):
    v, av = archive.inspect(message((name, data)), archive.Limits(**limits), antivirus, clamd)
    return v, av, next(iter(v.data.values()), None) if v.data else None


@contextlib.contextmanager
def fake_clamd(answer=None):
    """A clamd that finds VIRUS in the plain bytes it gets and keeps what it was given."""
    srv = socket.create_server(("127.0.0.1", 0))
    seen: list[bytes] = []

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn, conn.makefile("rb") as f:
                f.read(len(b"zINSTREAM\0"))
                data = b""
                while len(head := f.read(4)) == 4 and (n := struct.unpack("!I", head)[0]):
                    data += f.read(n)
                if len(head) < 4:
                    continue  # closed in the middle: a limit
                seen.append(data)
                conn.sendall(answer or (b"stream: Claude.Test FOUND\0" if VIRUS in data else b"stream: OK\0"))

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield srv.getsockname(), seen
    finally:
        srv.close()


NEST = zipped([("in.tgz", gzip.compress(tarred("d/a.js", b"1"))), ("r.txt", b"2")])


@pytest.mark.parametrize(("name", "data", "files"), [
    ("a.zip", zipped([("счёт.exe", b"MZ")]), ("счёт.exe",)),
    ("a.zip", zipped([("a.exe", b"MZ")], zip64=True), ("a.exe",)),
    ("a.zip", zipped([("a.exe", b"MZ")], zipfile.ZIP_LZMA), ("a.exe",)),
    ("a.tar", tarred("d/a.js", b"1"), ("d/a.js",)),
    ("a.tgz", gzip.compress(tarred("d/a.js", b"1")), ("d/a.js",)),
    ("run.exe.gz", gzip.compress(b"MZ"), ("run.exe",)),
    ("run.exe.xz", lzma.compress(b"MZ"), ("run.exe",)),
    ("run.js.bz2", bz2.compress(b"1"), ("run.js",)),
    ("a.zip", NEST, ("in.tgz/d/a.js", "in.tgz", "r.txt")),
    ("photo.jpg", zipped([("a.exe", b"MZ")]), ("a.exe",)),  # by content, not by name
    ("a.bin", b"junk" * 50 + zipped([("a.exe", b"MZ")]), ("a.exe",)),
    ("a.docx", zipped([("a.exe", b"MZ")]), ("a.exe",)),  # only the name is of a document
    ("a.zip", zipped([("d.docx", zipped([("[Content_Types].xml", b"<x/>")]))]), ("d.docx",)),
], ids=range(13))
def test_what_is_inside(name, data, files):
    v, _av, a = look(name, data)
    assert v.result == "clean" and a == F.Archive(files)


@pytest.mark.parametrize(("name", "data"), [
    ("a.pdf", b"%PDF-1.4 text"), ("a.txt", b"BZhello, this is a text"), ("a.bin", b"\x5d\x00\x00" + b"q" * 99),
    ("a.docx", zipped([("[Content_Types].xml", b"<x/>"), ("word/document.xml", b"1")])),
], ids=("pdf", "text", "bin", "docx"))
def test_no_archive(name, data):
    v, av, a = look(name, data)
    assert v.result == "no_archive" and a is None and av is None


def test_password():
    v, _av, a = look("a.zip", locked(zipped([("a.exe", b"MZ"), ("b.txt", b"1")])))
    assert v.result == "encrypted" and a.encrypted and a.files == ("a.exe", "b.txt") and "[password]" in v.detail


@pytest.mark.parametrize(("name", "data", "why"), [
    ("a.zip", zipped([("a.txt", b"x" * 5000), ("b.txt", b"1")])[:60], "format"),
    ("a.rar", b"not a rar at all", "format"),
    ("a.ace", b"**ACE**", "format"),
], ids=("cut", "rar", "ace"))
def test_damaged_or_unknown(name, data, why):
    v, _av, a = look(name, data)
    assert v.result == "partial" and a.partial and f"not checked in full: {why}" in v.detail


def test_limits_still_list_what_is_behind():
    """A deep, big or long archive put first does not hide the file next to it, except by number and time."""
    deep = zipped([("deep.zip", zipped([("x.zip", zipped([("y", b"1")]))])), ("evil.exe", b"MZ")])
    v, _av, a = look("a.zip", deep, depth=2)
    assert a.partial and "evil.exe" in a.files and "depth" in v.detail
    v, _av, a = look("a.zip", zipped([("zeros", bytes(3 << 20)), ("evil.exe", b"MZ")]), unpacked=1 << 20)
    assert a.partial and a.files == ("zeros", "evil.exe") and "size" in v.detail
    v, _av, a = look("a.zip", zipped([(f"f{i}", b"1") for i in range(20)]), files=10)
    assert a.partial and len(a.files) == 10 and "files" in v.detail
    v, _av, a = look("a.zip", zipped([("a", b"1")]), seconds=0)
    assert a.partial and "time" in v.detail


def test_a_long_name_keeps_its_extension():
    assert archive_worker.clean("a" * 400 + ".exe").endswith("a.exe")
    assert archive_worker.clean("a\\b\x00\u202ec.exe") == "a/b??c.exe"


def test_contents_go_to_clamd():
    bad = zipped([("ok.txt", b"1"), ("in.zip", zipped([("v.bin", VIRUS)], zipfile.ZIP_LZMA))])
    with fake_clamd() as (addr, seen):
        v, av, a = look("a.zip", bad, CLEAN, addr)
        assert av == Result("antivirus", "virus", detail="Claude.Test") and VIRUS in seen
        assert v.result == "clean" and "virus Claude.Test in in.zip/v.bin" in v.detail
        seen.clear()
        _v, av, _a = look("a.docx", zipped([("[Content_Types].xml", b"<x/>"), ("m.bin", VIRUS)]), CLEAN, addr)
        assert av.result == "virus"  # a document is not listed, but scanned
        _v, av, _a = look("a.zip", zipped([("ok.txt", b"1")]), CLEAN, addr)
        assert av == CLEAN
        for data in (locked(zipped([("a", b"1")])), zipped([("a.txt", b"x" * 5000)])[:60]):
            _v, av, _a = look("a.zip", data, CLEAN, addr)
            assert av.result == "partial"  # never "clean" for what nobody has seen
        seen.clear()
        for before in (None, Result("antivirus", "virus", detail="X"), Result("antivirus", "not_checked")):
            assert look("a.zip", bad, before, addr)[1] == before
        assert seen == []


def test_clamd_limits_and_a_clamd_that_does_not_answer():
    ok = zipped([("ok.txt", b"1")])
    with fake_clamd(b"stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0") as (addr, _seen):
        v, av, _a = look("a.zip", ok, CLEAN, addr)
        assert v.result == "partial" and av.result == "partial"
    with fake_clamd(b"INSTREAM: something ERROR\0") as (addr, _seen), pytest.raises(CheckUnavailable):
        look("a.zip", ok, CLEAN, addr)
    with pytest.raises(CheckUnavailable):  # the port of the closed server
        look("a.zip", ok, CLEAN, addr)


@pytest.mark.parametrize(("answer", "why"), [
    (([], "failed"), "failed"), (([], "time"), "time"), (OSError("no memory"), "failed"),
], ids=("crash", "time", "start"))
def test_a_crash_of_the_worker_marks_and_does_not_stop_the_message(answer, why):
    def broken(*_a):
        if isinstance(answer, Exception):
            raise answer
        return answer

    v, av = archive.inspect(message(("a.zip", NEST)), archive.Limits(), CLEAN, None, broken)
    assert v.result == "partial" and why in v.detail and av.result == "partial"


def test_a_real_crash_of_the_worker(monkeypatch, tmp_path):
    bad = tmp_path / "w.py"
    bad.write_text("import os; os._exit(139)")
    monkeypatch.setattr(archive, "WORKER", bad)
    assert look("a.zip", NEST)[0].result == "partial"


def item(type_, value=None, ext=("exe", "js")):
    return objects.prepare("what", type_, value, {"rules.dangerous_extensions": " ".join(ext)}.get)


def test_rule_objects():
    a = F.Attachment("a.zip", "application/zip", F.Archive(("d/Run.EXE", "b.txt"), encrypted=True))
    m = objects.attachment_matches
    assert m(item("archive_dangerous"), a) and not m(item("archive_dangerous", ext=("bat",)), a)
    assert m(item("archive_filename", {"regex": r"^b\.txt$"}), a)
    assert not m(item("archive_filename", {"regex": "zzz"}), a)
    assert m(item("archive_encrypted"), a) and not m(item("archive_partial"), a)
    assert m(item("archive_partial"), F.Attachment("a", "b", F.Archive(partial=True)))
    assert m(item("archive_dangerous"), F.Attachment("a", "b", F.Archive(("a.exe. ",))))  # Windows drops the tail
    plain = F.Attachment("a.exe", "application/zip")
    assert not any(m(item(t), plain) for t in ("archive_dangerous", "archive_encrypted", "archive_partial"))
    assert not m(item("dangerous_attachment"), a)  # the old object looks at the attachment itself, as before


def enable(session, name):
    session.scalars(select(Rule).where(Rule.name == name)).one().enabled = True
    session.commit()


def test_starter_rules_are_off_and_work_when_on(engine, starter, monkeypatch, vault):
    names = ("Dangerous file in archive", "Archive with password")
    assert [starter.scalars(select(Rule).where(Rule.name == n)).one().enabled for n in names] == [False, False]
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    raw = message(("bad.zip", zipped([("run.exe", b"MZ")])), ("ok.zip", zipped([("a.txt", b"1")])))

    rc, sm = run(factory, monkeypatch, vault, raw, env())
    assert rc == 0 and b"X-MKMG-Archive: clean" in sm.calls[0][1] and b"bad.zip" in sm.calls[0][1]
    assert b"removed by the mail gateway" not in sm.calls[0][1]

    enable(starter, names[0])
    rc, sm = run(factory, monkeypatch, vault, raw, env())
    body = sm.calls[0][1]
    assert rc == 0 and body.count(b"removed by the mail gateway") == 1
    assert b'filename="ok.zip"' in body and b'filename="bad.zip"' not in body
    assert [q.kind for q in starter.scalars(select(QuarantineItem))] == ["attachment"]

    enable(starter, names[1])
    rc, sm = run(factory, monkeypatch, vault, message(("p.zip", locked(zipped([("a.txt", b"1")])))), env())
    assert rc == 0 and sm.calls == []
    starter.expire_all()
    assert [m.outcome for m in starter.scalars(select(Message))].count("quarantined") == 1
    found = sorted(v.result for v in starter.scalars(select(Verdict).where(Verdict.source == "archive")))
    assert found == ["clean", "clean", "encrypted"]


def test_the_switch(engine, starter, monkeypatch, vault):
    """Off: no worker, no verdict to match, the message as before."""
    SettingsService(starter).set("archive.check", "off", "test")
    enable(starter, "Dangerous file in archive")
    monkeypatch.setattr(archive, "inspect", lambda *_a: pytest.fail("the check is off"))
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    rc, sm = run(factory, monkeypatch, vault, message(("bad.zip", zipped([("run.exe", b"MZ")]))), env())
    assert rc == 0 and b"X-MKMG-Archive: not_checked" in sm.calls[0][1]
    assert b"removed by the mail gateway" not in sm.calls[0][1]


def test_settings_reach_the_check(session):
    s = SettingsService(session)
    c = checks.CheckConfig.load(session)
    assert c.archives and c.archive_scan and c.archive_limits == archive.Limits()
    for k, v in {"max_files": 7, "max_depth": 2, "max_unpacked_mb": 3, "timeout_seconds": 300}.items():
        s.set(f"archive.{k}", v, "test")
    s.set("archive.scan", "off", "test")
    c = checks.CheckConfig.load(session)
    third = s.get("filter.time_limit_seconds") / 3
    assert c.archive_limits == archive.Limits(7, 2, 3 * archive.MB, third) and not c.archive_scan


def test_scan_switch_and_the_antivirus_switch():
    raw = message(("a.zip", zipped([("v", VIRUS)])))
    base = {"antivirus": True, "spam": False, "spam_max_bytes": 1, "timeout": 5, "spf": False, "spf_skip": (),
            "archives": True}
    with fake_clamd() as (addr, seen):
        sv = checks.Services(clamav=services().clamav, clamd=addr)

        def av(**kw):
            res = checks.run_checks(raw, "in", None, checks.CheckConfig(**{**base, **kw}), sv)
            return next(r for r in res if r.source == "antivirus").result

        assert av() == "virus"
        seen.clear()
        assert av(archive_scan=False) == "clean" and av(antivirus=False) == "not_checked" and seen == []


def test_facts_survive_other_changes_of_the_message(session, starter):
    raw = message(("a.txt", b"1"), ("bad.zip", zipped([("run.exe", b"MZ")])))
    v, _ = archive.inspect(raw, archive.Limits(), None)
    f = F.build(b"X-Added: 1\n" + raw, "in", "a@example.org", None, {}, archives=v.data)
    assert [a.archive is not None for a in f.attachments] == [False, True]
    enable(starter, "Dangerous file in archive")
    assert [c.type for c in decide(starter, f).changes] == ["remove_attachments"]
    assert "Dangerous file in archive" in store.export_rules(starter)


def test_console_tab_and_objects(engine, starter, vault, tmp_path):
    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    page = client.get("/config/virus?tab=archives").text
    for key in ("archive.check", "archive.scan", "archive.max_files", "archive.max_unpacked_mb"):
        assert key in page
    g = starter.scalars(select(ObjectGroup).where(ObjectGroup.name == "archive-password")).one()
    url = f"/objects/what/{g.id}"
    page = client.get(url).text
    assert "Archive with a password" in page and "archive_filename" in page
    for data in ({"type": "archive_partial"}, {"type": "archive_filename", "regex": r"\.scr$"}):
        done = client.post(url, data={"csrf": csrf(client), "action": "add_item", **data}, follow_redirects=False)
        assert done.status_code == 303
    starter.expire_all()
    assert [i.type for i in g.items] == ["archive_encrypted", "archive_partial", "archive_filename"]


@pytest.mark.skipif(sys.platform == "win32", reason="limits of the process are POSIX")
def test_the_memory_limit_of_the_process(monkeypatch):
    monkeypatch.setattr(archive, "BASE_MEMORY", -300 * archive.MB)
    assert look("a.zip", zipped([("z", bytes(90 << 20))]))[0].result == "partial"


# --- what the review got past the first version

EVIL = zipped([("evil.exe", VIRUS)], zipfile.ZIP_LZMA)


@pytest.mark.parametrize("start", [b"BZh", b"\x1f\x8b", b"\x5d\x00\x00", b"\x04\x22\x4d\x18", b"LZIP"], ids=range(5))
def test_a_false_start_does_not_hide_a_zip(start):
    with fake_clamd() as (addr, _seen):
        v, av, a = look("a.zip", start + b"junk" * 9 + EVIL, CLEAN, addr)
        assert a is not None and "evil.exe" in a.files and av.result == "virus", v
        v, av, a = look("b.zip", zipped([("in.zip", start + b"junk" * 9 + EVIL)]), CLEAN, addr)
        assert "in.zip/evil.exe" in a.files and av.result == "virus", v


def test_a_false_start_of_a_tar():
    assert look("a.tar", tarred("BZh.exe", b"1"))[2].files == ("BZh.exe",)


@pytest.mark.parametrize("attr", [0o040755 << 16, 0x10], ids=("unix", "dos"))
def test_a_file_that_says_it_is_a_folder(attr):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_LZMA) as z:
        z.writestr("d/", b"")
        info = zipfile.ZipInfo("evil.exe")
        info.external_attr, info.compress_type = attr, zipfile.ZIP_LZMA
        z.writestr(info, VIRUS)
    with fake_clamd() as (addr, _seen):
        _v, av, a = look("a.zip", out.getvalue(), CLEAN, addr)
    assert a.files == ("evil.exe",) and a.partial and av.result in ("virus", "partial")


def test_nul_in_the_name_reaches_the_database(engine, starter, monkeypatch, vault):
    raw = message(("run.gz", gzip.compress(b"MZ"))).replace(b'filename="run.gz"', b"filename*=utf-8''run%00.gz")
    rc, sm = run(sessionmaker(bind=engine, expire_on_commit=False), monkeypatch, vault, raw, env())
    assert rc == 0 and len(sm.calls) == 1
    v = starter.scalars(select(Verdict).where(Verdict.source == "archive")).one()
    assert v.result == "clean" and "\0" not in v.detail


@pytest.mark.parametrize("bad", [
    b"MSCF" + b"junk" * 50, b"??-lh5-" + b"junk" * 50, b"x" * 257 + b"ustar" + b"x" * 400,
    b"%PDF-1.4 " + b"x" * 500 + b"PK\x05\x06" + b"y" * 300,
], ids=("cab", "lha", "tar", "pdf"))
def test_a_damaged_neighbour_does_not_hide_the_others(bad):
    raw = message(("logo.dat", bad), ("a.zip", EVIL))
    with fake_clamd() as (addr, _seen):
        v, av = archive.inspect(raw, archive.Limits(), CLEAN, addr)
    assert ("evil.exe",) in [a.files for a in v.data.values()] and av.result == "virus" and "failed" not in v.detail
    assert bad[:4] != b"%PDF" or len(v.data) == 1


def test_a_crash_costs_one_attachment_only(monkeypatch, tmp_path):
    w = tmp_path / "w.py"
    src = archive.WORKER.read_text("utf-8").replace(
        '        data = stdin.read(it["size"])\n',
        '        data = stdin.read(it["size"])\n        if it["name"] == "crash.zip":\n            __import__("os")._exit(3)\n')
    w.write_text(src, "utf-8")
    monkeypatch.setattr(archive, "WORKER", w)
    v, _ = archive.inspect(message(("a.zip", NEST), ("crash.zip", NEST), ("b.zip", EVIL)), archive.Limits(), None)
    got = {n: (a.partial, bool(a.files)) for n, a in zip("acb", v.data.values(), strict=True)}
    assert got == {"a": (False, True), "c": (True, False), "b": (False, True)}


def test_the_name_in_the_zip_directory_counts():
    data = zipped([("note.txt", b"MZ")])
    i = data.index(b"note.txt", data.index(b"PK\x01\x02"))
    assert set(look("a.zip", data[:i] + b"evil.exe" + data[i + 8:])[2].files) == {"note.txt", "evil.exe"}


def test_two_archives_glued_together():
    _v, _av, a = look("a.zip", tarred("a.txt", b"1") + zipped([("evil.exe", b"MZ")]))
    assert {"a.txt", "evil.exe"} <= set(a.files)


def test_the_name_in_gzip_does_not_replace_the_other():
    out = io.BytesIO()
    with gzip.GzipFile("note.txt", "wb", fileobj=out) as f:
        f.write(b"MZ")
    assert set(look("run.exe.gz", out.getvalue())[2].files) == {"note.txt", "run.exe"}


@pytest.mark.parametrize(("name", "data"), [
    ("a.vhdx", b"vhdxfile" + bytes(600)), ("a.dat", b"vhdxfile" + bytes(600)), ("a.dat", b"MSWIM\0\0\0" + bytes(600)),
    ("a.dat", bytes(1024) + b"conectix" + bytes(504)), ("a.vhd", b"x" * 99), ("a.zip.002", b"x" * 99),
    ("a.iso", bytes(0x8001) + b"CD001" + bytes(4000)),
    ("a.iso", bytes(0x8001) + b"CD001" + bytes(2043) + b"\0NSR02" + bytes(4000)),
], ids=range(8))
def test_images_we_cannot_read_are_not_silent(name, data):
    assert look(name, data)[0].result == "partial"


def test_an_old_tar_under_another_name():
    b = bytearray(tarred("evil.exe", b"MZ"))
    b[257:265] = bytes(8)
    b[148:156] = b" " * 8
    b[148:156] = b"%06o\0 " % sum(b[:512])
    assert look("photo.dat", bytes(b))[2].files == ("evil.exe",)


def test_a_program_in_a_document_is_shown():
    data = zipped([("[Content_Types].xml", b"<x/>"), ("word/media/a.png", b"1"), ("evil.exe", b"MZ")])
    assert "evil.exe" in look("a.docx", data)[2].files


@pytest.mark.parametrize("header", [b"X-MKMG-Z: a\r\rfoo\n", b"X-Z: a\r\rfoo\n"], ids=("ours", "other"))
def test_a_lone_cr_does_not_hide_the_attachments(engine, starter, monkeypatch, vault, header):
    """Python ends the headers there. Ours is removed before delivery; with another one the parts are in doubt."""
    enable(starter, "Dangerous file in archive")
    raw = header + message(("bad.zip", zipped([("run.exe", b"MZ")])))
    rc, sm = run(sessionmaker(bind=engine, expire_on_commit=False), monkeypatch, vault, raw, env())
    assert rc == 0
    if header.startswith(b"X-MKMG"):
        assert b"removed by the mail gateway" in sm.calls[0][1] and b'filename="bad.zip"' not in sm.calls[0][1]
    else:
        assert sm.calls == []
        assert [q.kind for q in starter.scalars(select(QuarantineItem))] == ["attachment"]


def test_a_lone_cr_in_the_text_is_harmless():
    assert scanners.mime(b"Subject: x\n\nold mac\rtext\r\rend\n").result == "ok"


def iso(udf):
    """A minimal ISO 9660 image with README.TXT; ``udf``: and the marks of a second, UDF tree."""
    def both(n, fmt):
        return struct.pack("<" + fmt, n) + struct.pack(">" + fmt, n)

    def record(name, sector, size, flags):
        body = both(sector, "I") + both(size, "I") + bytes([126, 12, 22, 0, 0, 0, 0, flags, 0, 0])
        body += both(1, "H") + bytes([len(name)]) + name
        body += b"" if len(body) % 2 == 0 else b"\0"
        return bytes([len(body) + 2, 0]) + body

    root = record(b"\0", 21, 2048, 2)
    pvd = (b"\1CD001\1\0" + b" " * 64 + bytes(8) + both(23, "I") + bytes(32) + both(1, "H") * 2 + both(2048, "H")
           + both(10, "I") + struct.pack("<II", 20, 0) + struct.pack(">II", 20, 0) + root).ljust(881, b" ") + b"\1"
    folder = root + record(b"\1", 21, 2048, 2) + record(b"README.TXT;1", 22, 5, 0)
    marks = [b"\0BEA01\1", b"\0NSR02\1"] if udf else [b"", b""]
    sectors = [pvd, b"\xffCD001\1", *marks, b"", folder, b"hello"]
    return bytes(16 * 2048) + b"".join(s.ljust(2048, b"\0") for s in sectors) + bytes(8192)


def test_iso_and_an_iso_with_a_second_tree():
    v, _av, a = look("a.iso", iso(udf=False))
    assert v.result == "clean" and a.files == ("README.TXT",)
    v, _av, a = look("a.iso", iso(udf=True))
    assert v.result == "partial" and a.files == ("README.TXT",)


def test_nul_is_removed_twice(session):
    raw = message(("run.gz", gzip.compress(b"MZ"))).replace(b'filename="run.gz"', b"filename*=utf-8''run%00.gz")
    v, _ = archive.inspect(raw, archive.Limits(), None)
    assert [a.files for a in v.data.values()] == [("run?",)]
    session.add(Message(gw_id="gw-claude-nul", direction="in", port=25))
    session.commit()
    checks.store(session, "gw-claude-nul", [Result("mime", "ok", detail="a\0b")])
    assert session.scalars(select(Verdict)).one().detail == "a?b"


def test_no_password_no_match():
    a = F.Attachment("a.zip", "application/zip", F.Archive(("b.txt",)))
    assert not any(objects.attachment_matches(item(t), a)
                   for t in ("archive_encrypted", "archive_partial", "archive_dangerous"))


# with a password; "hdr": the names are hidden too. 7z by py7zr, rar made by hand from the format description
LOCKED = {
    "pass.7z": (
        "N3q8ryccAAQRccvctgAAAAAAAAAWAAAAAAAAAD5ERTYeTmtjX+UeaYuOFOBGYh1d1NKnisyL8mFwkqfwP2mKPuAAnACO"
        "XQAAgTMHrg/QDv4RSx6sYMbVRgzxm2NzxqW8Lp5nDy3JC8ycklqR0q5k1h+bYqE+VBdDovU8/3MRcm19rghGvWdQmJje"
        "0PsWNHe53o7hqkXFj3F0H0y9AIOlfVbJFA26JUaRY5DiyDtB143Q10beqk6RLBIAKCTYPinU7AGWZDLbL0PG0BzLsAxw"
        "hCkAAAAAABcGIAEJgJYABwsBAAEhIQEYDICdAAA="),
    "passhdr.7z": (
        "N3q8ryccAARwnclfwAAAAAAAAAAqAAAAAAAAAEVr/gdg9yWCq8rGDxw7KA4L04MCRPbbjaq6Co+/KKwahN285G8bcYHQ"
        "EYBo8huoCdP+/lQ5CZ/RFNDgCDmsFFUIsXSQcw5alBuNmuTCFkWSwlRN16nBuAlg1RRmxr0GxB9DK28Tl34NtkBnjQaF"
        "mx6o9msZtoJBT9h6jceGCpH5MBcE3T5sZCxBYIHrzV9mIY5IcttCtDRfhF+qMWg/E1GT4rJTp7IWvrzXxV32nWP9goKR"
        "cT62cvmy3YCPOJrZo2oIVPcXBiABCYCgAAcLAQABJAbxBwESUw+jkB7PxmbMWYMwtRbW3fepDICdAAA="),
    "pass4.rar": (
        "UmFyIRoHAM+QcwAADQAAAAAAAABV/XQEhDYAEAAAABAAAAACVUu77AAAAFodMA4AIAAAAGNsYXVkZS1ydW4uZXhlc2Fs"
        "dHNhbHQAAAAAAAAAAAAAAAAAAAAAxD17AEAHAA=="),
    "passhdr4.rar": (
        "UmFyIRoHAM6Zc4AADQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAA"),
    "pass5.rar": (
        "UmFyIRoHAQDFGjMyAwEAAG5M0J9BAgMlEAQQIFVLu+wAAQ5jbGF1ZGUtcnVuLmV4ZSQBAAAPAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGbI6NQMFAAA="),
    "passhdr5.rar": (
        "UmFyIRoHAQAPOyyeFQQAAAAPAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
}


@pytest.mark.parametrize("name", LOCKED)
def test_password_in_7z_and_rar(name):
    v, _av, a = look(name, base64.b64decode(LOCKED[name]))
    assert v.result == "encrypted" and a.encrypted, v


def test_an_archive_that_gives_nothing_is_not_clean():
    assert look("x.dat", b"Rar!\x1a\x07\x01\0" + b"q" * 99)[0].result == "partial"
    assert look("empty.zip", zipped([]))[0].result == "clean"
    assert look("a.zip", zipped([("empty/", b"")]))[0].result == "clean"
