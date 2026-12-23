"""ADR-0033: macros in Office documents — the search, the verdict, the rules, the switches, the console."""

from __future__ import annotations

import base64
import struct
import time

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from console_support import add_users, csrf, login, make_client
from gw.db.models import Verdict
from gw.db.models_rules import ObjectGroup, QuarantineItem
from gw.mail import archive, archive_worker, checks, office_macros
from gw.mail.scanners import CheckUnavailable, Result
from gw.rules import facts as F
from gw.rules import objects
from gw.settings import SettingsService
from office_support import VBA, active, compound, docm, docx, slides, workbook, zipped
from rules_support import env, run, services
from test_archive import enable, fake_clamd, item, locked, message

try:
    archive_worker.library()
except OSError:
    pytest.skip("libarchive is not installed", allow_module_level=True)

CLEAN = Result("antivirus", "clean")
ARTICLE = b'ContentType="application/vnd.ms-office.vbaProject" macrosPresent="yes"'
MHT = (b"MIME-Version: 1.0\nContent-Type: multipart/related; boundary=q\n\n--q\nContent-Type: text/html\n\n<p>\n--q\n"
       b"Content-Type: application/x-mso\nContent-Transfer-Encoding: base64\n\n%s\n--q--\n")
FODT = (b'<office:document xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        b'xmlns:o="http://openoffice.org/2004/office">%s</office:document>')
ODT = zipped({"mimetype": b"application/vnd.oasis.opendocument.text", "content.xml": b"<x/>"})
PLAIN = compound(("WordDocument", b"x"))
XLM_TYPE = b'<Override PartName="/xl/a.xml" ContentType="application/vnd.ms-excel.macrosheet+xml"/>'
WORD_XML = b'<?xml version="1.0"?><w:wordDocument xmlns:w="w"%s><w:binData w:name="editdata.mso">%s</w:binData></w:wordDocument>'


def ask(*files, antivirus=None, clamd=None, archives=True, **limits):
    return archive.examine(message(*files), archive.Limits(**limits), antivirus, clamd,
                           archives=archives, macros=True)


FOUND = {
    "a.doc": VBA,
    "small.doc": compound("Macros", "VBA", ("_VBA_PROJECT", b"x"), small=True),
    "only-stream.doc": compound(("_VBA_PROJECT", b"x")),
    "a.docm": docm(),
    "renamed.docx": docx({"word/other.bin": VBA}),
    "by-type.docm": docx({"word/v.bin": b"?"}, b'<Default ContentType="application/vnd.ms-office.vbaProject"/>'),
    "a.xlsm": docx({"xl/macrosheets/sheet1.xml": b"<x/>"}, XLM_TYPE),
    "utf16.xlsm": zipped({"[Content_Types].xml": f'<?xml version="1.0"?><Types>{XLM_TYPE.decode()}</Types>'.encode("utf-16")}),
    "a.xls": compound(("Workbook", workbook(0, 1))),
    "a.ppt": compound(("PowerPoint Document", slides(VBA))),
    "raw.ppt": compound(("PowerPoint Document", slides(VBA, packed=False))),
    "in-zip.zip": zipped({"d/report.docm": docm()}),
    "old-in-zip.zip": zipped({"report.doc": VBA}),
    "zip-in-zip.zip": zipped({"a.zip": zipped({"report.docm": docm()})}),
    "in-docx.docx": docx({"word/embeddings/b.docm": docm()}),
    "in-doc.doc": compound(("WordDocument", b"x"), ("Package", docm())),
    "native.doc": compound(("\x01Ole10Native", b"\x10\0\0\0name.doc\0" + VBA)),
    "letter.msg": compound(("__substg1.0_37010102", VBA)),
    "word.xml": WORD_XML % (b' w:macrosPresent="yes"', b""),
    "word2.xml": WORD_XML % (b"", active(VBA)),
    "word3.xml": WORD_XML % (b' w:macrosPresent="y&#101;s"', b""),
    "spaced.xml": WORD_XML % (b"", b" \n ".join(active(VBA)[i:i + 5] for i in range(0, len(active(VBA)), 5))),
    "flat.xml": b'<p:package xmlns:p="http://schemas.microsoft.com/office/2006/xmlPackage"><p:part p:contentType="application/vnd.ms-office.vbaProject"/></p:package>',
    "page.mht": MHT % active(VBA),
    "digits.mht": b"X-Foo1: a\n" + MHT % active(VBA),
    "long.mht": b"X-Foo: " + b"a" * 70000 + b"\n" + MHT % active(VBA),
    "prefix.xml": '<ж:wordDocument xmlns:ж="w" ж:macrosPresent="yes"/>'.encode(),
    "a.sxw": zipped({"mimetype": b"application/vnd.sun.xml.writer", "Basic/Standard/M.xml": b"<x/>"}),
    "manifest.odt": zipped({"Basic/Standard/M.xml": b"<x/>", "META-INF/manifest.xml":
                            b'<m t="application/vnd.oasis.opendocument.text"/>'}),
    "ole.fodt": FODT % (b"<office:binary-data>" + base64.b64encode(VBA) + b"</office:binary-data>"),
    "a.fodt": FODT % b'<o:module o:name="M">Sub Main</o:module>',
    "sheet.mso": base64.b64decode(active(VBA)),
    "escaped.xlsm": docx({"xl/a.xml": b"<x/>"}, XLM_TYPE.replace(b"macrosheet", b"macro&#115;heet")),
    "sheet.xlsm": docx({"xl/a.xml": b'<xm:macrosheet xmlns:xm="m"/>'}),
    "many.doc": compound(("Package", docx({"word/vbaProject.bin": VBA, **{f"a/{i}.png": b"1" for i in range(1100)}})),
                         ("Zlast", b"x" * 70000)),
    "a.odt": zipped({"mimetype": b"application/vnd.oasis.opendocument.text", "Basic/Standard/Module1.xml": b"<x/>"}),
}


@pytest.mark.parametrize("name", FOUND)
def test_macros_are_found(name):
    v, _av, m = ask((name, FOUND[name]))
    assert (m.result, m.detail) == ("found", name)
    assert [a.macros for a in v.data.values()] == [True]


NONE = {
    "a.doc": PLAIN,
    "small.doc": compound(("WordDocument", b"x"), ("Data", b"y" * 200), small=True),
    "a.docx": docx({"word/media/image1.png": b"x"}),
    "article.docx": docx({"word/document2.xml": b"<w:t xmlns:w='w'>" + ARTICLE + b"</w:t>"}),
    "article.xml": WORD_XML % (b"", ARTICLE),
    "a.fodt": FODT % b"<o:libraries/>",
    "scripts.zip": zipped({"Scripts/a.js": b"1", "c.doc": compound(("Package", ODT))}),
    "scripts.doc": compound(("P1", ODT), ("P2", zipped({"Scripts/a.js": b"1"}))),
    "a.xls": compound(("Workbook", workbook(0, 2))),
    "a.ppt": compound(("PowerPoint Document", slides(PLAIN))),
    "in-zip.zip": zipped({"a.docx": docx()}),
    "word.xml": WORD_XML % (b"", active(PLAIN)),
    "a.odt": zipped({"mimetype": b"application/vnd.oasis.opendocument.text", "Basic/script-lc.xml": b"<x/>",
                     "Basic/Standard/script-lb.xml": b"<x/>"}),
}


@pytest.mark.parametrize("name", NONE)
def test_no_macros(name):
    v, _av, m = ask((name, NONE[name]))
    assert (m.result, m.detail) == ("no_macros", None) and not any(a.macros or a.macros_unseen for a in v.data.values())


@pytest.mark.parametrize(("name", "data"), [
    ("a.txt", b"the stream is called _VBA_PROJECT, type application/vnd.ms-office.vbaProject"),
    ("b.txt", b"Note: the type is application/vnd.ms-office.vbaProject"),
    ("a.epub", zipped({"mimetype": b"application/epub+zip", "Scripts/a.js": b"1"})),
    ("a.nuspec", b'<package xmlns="http://schemas.example.org/nuspec.xsd"><metadata/></package>'),
    ("zip.eml", MHT.replace(b"x-mso", b"zip") % base64.b64encode(zipped({"a.txt": b"1"}))),
    ("stored.zip", zipped({"a.txt": b"\nContent-Type: text/plain\n\nx"})),
    ("a.html", b"<html><package><br>" + ARTICLE), ("b.html", b"<p a='1' " + ARTICLE + b"></p>"),
    ("a.eml", b"Subject: x\nContent-Type: text/plain\n\nhello"),
    ("a.zip", zipped({"a.txt": b"1"})), ("a.pdf", b"%PDF-1.4"), ("a.xml", b"<?xml version='1.0'?><a/>")])
def test_not_a_document(name, data):
    assert ask((name, data))[2] == Result("macros", "no_documents")


PARTIAL = {
    "pass.docx": (compound(("EncryptedPackage", b"x"), ("EncryptionInfo", b"x")), "password"),
    "pass.xls": (compound(("Workbook", workbook(1, locked=True))), "password"),
    "pass.ppt": (compound(("PowerPoint Document", struct.pack("<HHI", 0, 0x2F14, 0))), "password"),
    "cut.doc": (PLAIN[:700], "not checked in full: format"),
    "cut.xls": (compound(("Workbook", workbook(0)[:-4] + b"\x01\0\xff\xff")), "not checked in full: format"),
    "bad.xml": (WORD_XML % (b"", b"QWN0aXZlTWlt" * 9), "not checked in full: format"),
    "pass.zip": (locked(zipped({"a.docm": docm()})), "password"),
    "pass-any.zip": (locked(zipped({"a.txt": b"1"})), "password"),
    "pass.odt": (zipped({"mimetype": b"application/vnd.oasis.opendocument.text", "encrypted-package": b"x",
                         "META-INF/manifest.xml": b"<m><manifest:encryption-data/></m>"}), "password"),
    "files.zip": (zipped({**{f"{i}.txt": b"1" for i in range(1000)}, "z.docm": docm()}),
                  "not checked in full: files"),
    "cut.xml": ((WORD_XML % (b"", b""))[:-9], "not checked in full: format"),
    "odd.xml": (WORD_XML % (b"", active(VBA)[:80] + b"<x/>" + active(VBA)[80:]), "not checked in full: format"),
    "late.xml": (b"\n" + WORD_XML % (b' w:macrosPresent="yes"', b""), "not checked in full: format"),
    "comment.xml": (b"\n<!-- <x> -->" + WORD_XML % (b' w:macrosPresent="yes"', b""), "not checked in full: format"),
    "ebcdic.xml": ("<?xml version='1.0'?><w:wordDocument xmlns:w='w' w:macrosPresent='yes'/>".encode("cp037"),
                   "not checked in full: format"),
    "whole.odt": (zipped({"mimetype": b"application/vnd.oasis.opendocument.text", "encrypted-package": b"x"}),
                  "password"),
    "junk.mht": (b"junk\n" + MHT % active(VBA), "not checked in full: format"),
    "bounds.mht": ((MHT % active(VBA)).replace(b"; boundary=q", b""), "not checked in full: format"),
    "bad.mso": (b"ActiveMime" + bytes(90), "not checked in full: format"),
}


@pytest.mark.parametrize("name", PARTIAL)
def test_what_could_not_be_seen_is_not_called_clean(name):
    data, why = PARTIAL[name]
    v, _av, m = ask((name, data))
    assert (m.result, m.detail) == ("partial", f"{name} [{why}]")
    assert [(a.macros, a.macros_unseen) for a in v.data.values()] == [(False, True)]


def test_damaged_file_with_the_name_of_the_vba_stream():
    bad = bytearray(VBA)
    bad[76:80] = struct.pack("<I", 9999)  # the table of sectors cannot be found
    assert ask(("a.doc", bytes(bad)))[2].result == "found"
    text = "_VBA_PROJECT\0".encode("utf-16le")
    assert ask(("a.doc", PLAIN[:512] + b"abc" + text))[2].result == "partial"


def test_hostile_chains_end():
    loop = bytearray(compound(("Workbook", workbook(0)), ("Data", b"x")))
    loop[-512:-508] = struct.pack("<I", 0)  # the first sector is followed by itself
    assert ask(("a.xls", bytes(loop)))[2].result == "partial"
    for i in range(24, 512, 4):  # any field of the header wrong
        bad = bytearray(PLAIN)
        bad[i:i + 4] = b"\xfe\xff\xff\x7f"
        try:
            office_macros.scan("", bytes(bad))
        except office_macros.Found:
            raise AssertionError(i) from None


def test_a_heavy_document_takes_nothing_from_the_archive_next_to_it():
    """Hundreds of streams on the same sectors, each unpacks to a lot: only the macro check runs out."""
    one = slides(b"PK\x03\x04" + bytes(60 << 20))
    heavy = bytearray(compound(("PowerPoint Document", one), *[("PowerPoint Document", b"x")] * 200))
    first = heavy.find("PowerPoint Document".encode("utf-16le"))
    for n in range(1, 201):
        heavy[first + n * 128 + 116:first + n * 128 + 124] = heavy[first + 116:first + 124]
    files = [("a.ppt", bytes(heavy)), ("b.zip", zipped({"a.txt": b"claude-test-virus"}))]
    began = time.monotonic()
    with fake_clamd() as (addr, _seen):
        v, av, m = archive.examine(message(*files), archive.Limits(seconds=8), CLEAN, addr, macros=True)
    assert (v.result, av.result, m.result) == ("clean", "virus", "partial") and time.monotonic() - began < 16
    assert [a.files for a in v.data.values() if a.files] == [("a.txt",)]
    # one budget for the whole document, not one for every stream
    spent = office_macros.Budget(lambda: None)
    office_macros._compound(bytes(heavy), spent)
    assert spent.left < 0


def test_wanted_is_quick_on_hostile_text():
    for text in (b"<" * 5_000_000, b"<" + b"a" * 5_000_000, b"a" * 5_000_000, b"<a:" * 2_000_000, b"\n" * 5_000_000):
        began = time.monotonic()
        office_macros.wanted(text)
        assert time.monotonic() - began < 3


def test_limits(monkeypatch):
    nest = compound(("Package", compound(("Package", compound(("Package", VBA))))))
    assert ask(("a.doc", nest), depth=5)[2].result == "found"
    m = ask(("a.doc", nest), depth=2)[2]
    assert (m.result, m.detail) == ("partial", "a.doc [not checked in full: depth]")
    monkeypatch.setattr(office_macros, "BUDGET", 5000)
    assert office_macros.scan("", compound(("Workbook", workbook(0) + bytes(9000))))[1] == "size"


def test_archive_and_antivirus_verdicts_stay_as_they_were():
    """What is embedded in a document is not an archive for the rules about archives, nor counted as one."""
    files = [("a.doc", compound(("Package", locked(zipped({"x.exe": b"MZ"})))[:2])), ("b.docm", docm()),
             ("c.zip", zipped({"run.exe": b"MZ"})), ("d.txt", b"1"), ("e.docx", PARTIAL["pass.docx"][0])]
    raw = message(*files)
    with fake_clamd() as (addr, seen):
        old = archive.inspect(raw, archive.Limits(), CLEAN, addr)
        before = list(seen)
        seen.clear()
        new = archive.examine(raw, archive.Limits(), CLEAN, addr, macros=True)
        assert new[:2] == old and seen == before
    shown = [(a.files, a.encrypted, a.partial) for a in new[0].data.values() if a.files]
    assert shown == [(a.files, a.encrypted, a.partial) for a in old[0].data.values()]


def test_a_virus_and_a_macro_are_both_told():
    raw = message(("a.docm", docx({"word/vbaProject.bin": VBA, "word/media/image1.png": b"claude-test-virus"})))
    with fake_clamd() as (addr, _seen):
        _v, av, m = archive.examine(raw, archive.Limits(), CLEAN, addr, macros=True)
    assert (av.result, m.result) == ("virus", "found")


def test_a_crash_on_a_document_is_not_an_archive_trouble():
    calls = []

    def crash(job, _data, _timeout):
        calls.append(job)
        return [], "failed"

    v, av, m = archive.examine(message(("a.doc", PLAIN)), archive.Limits(), CLEAN, ("127.0.0.1", 1), crash,
                               macros=True)
    assert (v.result, av.result, m.result) == ("no_archive", "clean", "partial") and len(calls) == 1

    def crash_on_macros(job, data, timeout):
        return ([], "failed") if job.get("macros") else archive._worker(job, data, timeout)

    v, av, m = archive.examine(message(("a.zip", zipped({"a.docm": docm()}))), archive.Limits(), None, None,
                               crash_on_macros, macros=True)
    assert (v.result, m.result, m.detail) == ("clean", "partial", "a.zip [not checked in full: failed]")

    def down(_job, _data, _timeout):
        return [{"clamd_error": "clamd: down"}], None

    with pytest.raises(CheckUnavailable):
        archive.examine(message(("a.docm", docm())), archive.Limits(), CLEAN, ("127.0.0.1", 1), down, macros=True)


def test_rule_objects():
    m = objects.attachment_matches
    doc = F.Attachment("a.docm", "x/y", F.Archive(macros=True))
    assert m(item("macros"), doc) and not m(item("macros_unseen"), doc)
    assert m(item("macros_unseen"), F.Attachment("a", "b", F.Archive(macros_unseen=True)))
    assert not any(m(item(t), doc) for t in ("archive_encrypted", "archive_partial", "archive_dangerous"))
    assert not any(m(item(t), F.Attachment("a.docm", "x/y")) for t in ("macros", "macros_unseen"))


def test_starter_rule_is_off_and_removes_the_attachment_when_on(engine, starter, monkeypatch, vault):
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    raw = message(("bad.doc", VBA), ("ok.docx", docx()), ("pack.zip", zipped({"b.docm": docm()})))
    rc, sm = run(factory, monkeypatch, vault, raw, env())
    assert rc == 0 and b"X-MKMG-Macros: found" in sm.calls[0][1] and b"X-MKMG-Virus: clean" in sm.calls[0][1]
    assert b"removed by the mail gateway" not in sm.calls[0][1]

    enable(starter, "Office macros")
    rc, sm = run(factory, monkeypatch, vault, raw, env())
    body = sm.calls[0][1]
    assert rc == 0 and body.count(b"removed by the mail gateway") == 2
    assert b'filename="ok.docx"' in body and b'filename="bad.doc"' not in body and b'filename="pack.zip"' not in body
    assert [q.kind for q in starter.scalars(select(QuarantineItem))] == ["attachment"]
    assert {v.result for v in starter.scalars(select(Verdict).where(Verdict.source == "macros"))} == {"found"}


def test_switches(engine, starter, monkeypatch, vault):
    raw = message(("bad.doc", VBA), ("a.zip", zipped({"run.exe": b"MZ", "b.docm": docm()})))
    base = {"antivirus": False, "spam": False, "spam_max_bytes": 1, "timeout": 5, "spf": False, "spf_skip": ()}

    def both(**kw):
        res = checks.run_checks(raw, "in", None, checks.CheckConfig(**base, **kw), services())
        by = {r.source: r.result for r in res}
        return by["archive"], by["macros"], checks.archives_of(res)

    a, m, data = both(archives=False, macros=True)
    assert (a, m) == ("not_checked", "found") and [x.files for x in data.values()] == [(), ()]
    a, m, data = both(archives=True, macros=False)
    assert (a, m) == ("clean", "not_checked") and not any(x.macros for x in data.values())
    assert both() == ("not_checked", "not_checked", {})

    s = SettingsService(starter)
    assert checks.CheckConfig.load(starter).macros
    s.set("macros.check", "off", "test")
    enable(starter, "Office macros")
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    rc, sm = run(factory, monkeypatch, vault, raw, env())
    assert rc == 0 and b"X-MKMG-Macros: not_checked" in sm.calls[0][1]
    assert b"removed by the mail gateway" not in sm.calls[0][1]


def test_console(engine, starter, vault, tmp_path):
    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    assert "macros.check" in client.get("/config/virus?tab=macros").text
    g = starter.scalars(select(ObjectGroup).where(ObjectGroup.name == "office-macros")).one()
    url = f"/objects/what/{g.id}"
    assert "Document with macros" in client.get(url).text
    done = client.post(url, data={"csrf": csrf(client), "action": "add_item", "type": "macros_unseen"},
                       follow_redirects=False)
    starter.expire_all()
    assert done.status_code == 303 and [i.type for i in g.items] == ["macros", "macros_unseen"]
