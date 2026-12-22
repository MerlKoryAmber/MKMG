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
import subprocess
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
from gw.mail import archive, archive_worker, checks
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
                while n := struct.unpack("!I", f.read(4))[0]:
                    data += f.read(n)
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
    assert v.result == "none" and a is None and av is None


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


@pytest.mark.parametrize(("fail", "why"), [
    (ValueError("exit -11"), "failed"), (subprocess.TimeoutExpired("x", 1), "time"), (OSError("no memory"), "failed"),
])
def test_a_crash_of_the_worker_marks_and_does_not_stop_the_message(fail, why):
    def broken(*_a):
        raise fail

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
def test_worker_limits_hold():
    v, _av, _a = look("a.zip", zipped([("z", bytes(200 << 20))]), unpacked=1 << 20)
    assert v.result == "partial"
