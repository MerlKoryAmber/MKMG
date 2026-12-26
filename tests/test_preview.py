"""Attachments shown in the quarantine (ADR-0037): the worker, the call of it, who sees what."""

import io
import json
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest
from PIL import Image

from console_support import add_users, login, make_client
from gw.db.models import Message, Verdict
from gw.i18n import RU
from gw.quarantine import links, preview, preview_worker
from gw.quarantine import store as qstore
from gw.settings import SettingsService

W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
S = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
R = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'


def packed(**parts) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in parts.items():
            z.writestr(name.replace("__", "/").replace("_xml", ".xml").replace("_rels/", "_rels/"), text)
    return out.getvalue()


def docx(body: str) -> bytes:
    return packed(**{"word/document.xml": f"<w:document {W}><w:body>{body}</w:body></w:document>"})


def xlsx(rows: str, **more) -> bytes:
    parts = {
        "xl/workbook.xml": f'<workbook {S} {R}><sheets><sheet name="Счета" r:id="rId1"/>'
                           '<sheet name="Тайный" state="hidden" r:id="rId2"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/>'
                                      '<Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/></Relationships>',
        "xl/sharedStrings.xml": f"<sst {S}><si><t>Имя</t></si><si><r><t>Ив</t></r><r><t>ан</t></r></si></sst>",
        "xl/styles.xml": f'<styleSheet {S}><numFmts><numFmt numFmtId="170" formatCode="dd/mm/yyyy"/></numFmts>'
                         '<cellXfs><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="170"/></cellXfs></styleSheet>',
        "xl/worksheets/sheet1.xml": f"<worksheet {S}><sheetData>{rows}</sheetData></worksheet>",
        "xl/worksheets/sheet2.xml": f"<worksheet {S}><sheetData/></worksheet>",
    }
    return packed(**{**parts, **more})


def picture(fmt="PNG", size=(40, 20), mode="RGB", **kw) -> bytes:
    out = io.BytesIO()
    Image.new(mode, size, "red" if mode == "RGB" else None).save(out, fmt, **kw)
    return out.getvalue()


def made(kind: str, data: bytes, ru: bool = False):
    return preview_worker.handle({"kind": kind, "ru": ru}, data)


def here(request: bytes) -> bytes:
    """The service as a plain process: the same program, the same protocol."""
    return subprocess.run([sys.executable, "-I", preview_worker.__file__], input=request, capture_output=True,
                          timeout=60).stdout


# --- what can be shown ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("name, data, kind", [
    ("a.png", picture(), "image"), ("photo.txt", picture("JPEG"), "image"), ("x", picture("GIF"), "image"),
    ("b.bmp", picture("BMP"), "image"), ("w.webp", picture("WEBP"), "image"),
    ("bill.pdf", b"%PDF-1.7\n", "pdf"), ("bill.pdf.exe", b"MZ\x90\0\x03", ""), ("bill.pdf", b"MZ\x90\0\x03", ""),
    ("a.docx", docx(""), "office"), ("a.doc", docx(""), "office"), ("a.xlsm", xlsx(""), "office"),
    ("a.zip", docx(""), ""), ("a.docx.zip", docx(""), ""), ("old.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", ""),
    ("t.txt", "Привет".encode("cp1251"), "text"), ("t.csv", b"a;b\n1;2", "table"), ("page.html", b"<script>", "text"),
    ("u.txt", "\ufeffhi".encode("utf-16-le"), "text"), ("run.bat", b"del *", ""), ("a.JS ", b"alert(1)", ""),
    ("a.exe", b"%PDF-1.4", ""), ("empty.txt", b"", ""), ("a.rar", b"Rar!\x1a\x07\0", ""), ("", b"plain", "text"),
], ids=[str(n) for n in range(24)])
def test_kind_is_told_by_the_content(name, data, kind):
    assert preview.kind_of(name, data) == kind


# --- the worker ----------------------------------------------------------------------------------------------
def test_a_picture_is_drawn_anew():
    head, out = made("image", picture("JPEG", (4000, 1000), comment=b"SECRET") + b"<script>tail")
    im = Image.open(io.BytesIO(out))
    assert head == {"kind": "image"} and im.size == (1600, 400) and b"SECRET" not in out and b"script" not in out
    _h, clear = made("image", picture("PNG", (10, 10), "RGBA"))
    assert Image.open(io.BytesIO(clear)).getpixel((5, 5)) == (255, 255, 255)
    grey = io.BytesIO()
    Image.new("I;16", (20, 20), 40000).save(grey, "PNG")
    assert Image.open(io.BytesIO(made("image", grey.getvalue())[1])).getpixel((5, 5))[0] == 156
    small = io.BytesIO()
    Image.frombytes("1", (3200, 3200), (b"\xff" * 400 + b"\0" * 400) * 1600).save(small, "PNG")
    out = Image.open(io.BytesIO(made("image", small.getvalue())[1]))
    assert out.size == (1600, 1600) and 100 < out.getpixel((800, 800))[0] < 156  # a scan stays readable
    turned = Image.new("RGB", (40, 20))
    exif = turned.getexif()
    exif[0x112] = 6
    buf = io.BytesIO()
    turned.save(buf, "JPEG", exif=exif)
    assert Image.open(io.BytesIO(made("image", buf.getvalue())[1])).size == (20, 40)


def test_a_picture_too_large_to_unpack_is_refused():
    bomb = picture("PNG", (9000, 9000), "1")
    assert len(bomb) < 200_000
    start = time.monotonic()
    assert made("image", bomb)[0] == {"kind": "none", "why": "big"} and time.monotonic() - start < 2
    assert made("image", picture()[:40])[0]["why"] == "broken"
    tiff = picture("TIFF")
    assert made("image", tiff)[0]["why"] == "broken"  # not one of the kinds agreed on


def test_the_first_page_of_a_pdf(monkeypatch):
    calls = []

    def run(argv, input=None, **_k):  # noqa: A002
        calls.append(argv)
        out = b"Title: x\nPages:          12\n" if "pdfinfo" in argv[0] else picture()
        return subprocess.CompletedProcess(argv, 0, out, b"")
    monkeypatch.setattr(preview_worker.subprocess, "run", run)
    head, body = made("pdf", b"%PDF-1.7")
    assert head == {"kind": "image", "pages": 12} and body == picture()
    assert calls[1][1:5] == ["-f", "1", "-l", "1"]
    monkeypatch.setattr(preview_worker.subprocess, "run", lambda argv, **_k: subprocess.CompletedProcess(
        argv, 1, b"", b"Command Line Error: Incorrect password\n"))
    assert made("pdf", b"%PDF-1.7")[0]["why"] == "password"

    def slow(argv, **_k):
        raise subprocess.TimeoutExpired(argv, 15)
    monkeypatch.setattr(preview_worker.subprocess, "run", slow)
    assert made("pdf", b"%PDF-1.7")[0]["why"] == "broken"


def test_text_and_csv():
    assert made("text", "Привет".encode("cp1251"))[0] == {"kind": "text", "text": "Привет", "cut": False}
    assert made("text", b"x" * 900_000)[0]["cut"]
    got = made("table", 'имя;"сумма; руб"\nИван;10\n'.encode())[0]
    assert got == {"kind": "table", "rows": [["имя", "сумма; руб"], ["Иван", "10"]], "cut": False}
    many = made("table", b"a,b\n" * 1000)[0]
    assert len(many["rows"]) == 300 and many["cut"]
    assert made("table", b"no separator")[0]["kind"] == "text"
    open_quote = made("table", b'a,"' + b"x\n" * 200_000)[0]
    assert open_quote["kind"] == "table" and open_quote["cut"] and len(open_quote["rows"]) == 1
    for lead in ("", "x"):  # the cut falls into the middle of a letter
        got = made("text", (lead + "я" * 500_000).encode())[0]
        assert got["cut"] and set(got["text"][1:]) == {"я"}
    assert made("text", "\ufeffhi".encode("utf-16-le"))[0]["text"].endswith("hi")


def test_a_word_document():
    p = "<w:p><w:r><w:t>{}</w:t></w:r></w:p>"
    got = made("office", docx(
        p.format("Счёт &lt;b&gt;") + "<w:p/>"
        "<w:p><w:pPr><w:tabs><w:tab w:pos='1'/></w:tabs><w:numPr/></w:pPr><w:r><w:t>one</w:t><w:tab/><w:t>two</w:t>"
        "<w:br/><w:delText>gone</w:delText><w:instrText>HYPERLINK</w:instrText></w:r></w:p>"
        f"<w:tbl><w:tr><w:tc>{p.format('A')}</w:tc><w:tc>{p.format('B')}{p.format('C')}</w:tc></w:tr></w:tbl>"
        f"<w:sdt><w:sdtContent>{p.format('in a field')}</w:sdtContent></w:sdt>"
        "<w:p><w:r><mc:AlternateContent xmlns:mc='m'><mc:Choice><w:t>once</w:t></mc:Choice><mc:Fallback>"
        "<w:t>twice</w:t></mc:Fallback></mc:AlternateContent></w:r></w:p>"))[0]
    assert got["blocks"] == [{"p": "Счёт <b>"}, {"p": "• one\ttwo"}, {"rows": [["A", "B\nC"]]},
                             {"p": "in a field"}, {"p": "once"}]
    hidden = made("office", docx(
        f"<w:tbl><w:tr><w:tc>{p.format('head')}</w:tc><w:sdt><w:sdtContent><w:tc>{p.format('CELL')}</w:tc></w:sdtContent></w:sdt></w:tr>"
        f"<w:sdt><w:sdtContent><w:tr><w:tc>{p.format('ROW')}</w:tc></w:tr></w:sdtContent></w:sdt></w:tbl>"
        "<w:p><w:moveFrom><w:r><w:t>old place</w:t></w:r></w:moveFrom></w:p>"
        "<w:p><w:moveTo><w:r><w:t>new place</w:t></w:r></w:moveTo></w:p>"))[0]
    assert hidden["blocks"] == [{"rows": [["head", "CELL"], ["ROW"]]}, {"p": "new place"}]
    long = made("office", docx(p.format("x" * 1000) * 500))[0]
    assert long["cut"] and sum(len(b["p"]) for b in long["blocks"]) == 200_000


def test_a_workbook():
    rows = ('<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>внутри</t></is></c></row><row r="2"/>'
            '<row r="3"><c r="A3" t="s"><v>1</v></c><c r="B3" s="1"><v>46014</v></c><c r="C3" s="2"><v>46014.5</v></c>'
            '<c r="D3"><v>0.30000000000000004</v></c><c r="E3" t="b"><v>1</v></c><c r="F3" t="s"><v>99</v></c>'
            '<c r="ZZ3"><v>7</v></c></row>')
    got = made("office", xlsx(rows), ru=True)[0]
    assert got["blocks"][0] == {"sheet": "Счета", "hidden": False}
    assert got["blocks"][1]["rows"] == [["Имя", "", "внутри"],
                                        ["Иван", "23.12.2025", "23.12.2025 12:00", "0.3", "TRUE"]]
    assert got["blocks"][2] == {"sheet": "Тайный", "hidden": True} and got["cut"]  # the column ZZ is left out
    assert made("office", xlsx(rows))[0]["blocks"][1]["rows"][1][1] == "2025-12-23"
    codes = ["_d#,##0", "#,##0*d", "[h]:mm", "0.0%", '# ##0.00"руб"', "[Red]General", "[mm]:ss", "[h]:mm:ss"]
    styles = (f'<styleSheet {S}><numFmts>' + "".join(f'<numFmt numFmtId="{200 + i}" formatCode="{c.replace(chr(34), "&quot;")}"/>'
              for i, c in enumerate(codes)) + "</numFmts><cellXfs>" + "".join(f'<xf numFmtId="{200 + i}"/>' for i in range(8))
              + "</cellXfs></styleSheet>")
    cells = "".join(f'<c s="{i}"><v>{v}</v></c>' for i, v in enumerate(["1500", "1500", "1.5", "0.15", "12345678901.25", "7", "0.01", "1.50001"]))
    got = made("office", xlsx(f"<row>{cells}<c t='s'><v>²</v></c></row>", **{"xl/styles.xml": styles}))[0]
    assert got["blocks"][1]["rows"] == [["1500", "1500", "36:00", "15%", "12345678901.25", "7", "14:24", "36:00:01"]]
    many = made("office", xlsx('<row><c><v>1</v></c></row>' * 5000))[0]
    assert len(many["blocks"][1]["rows"]) == 300 and many["cut"]


@pytest.mark.parametrize("data", [
    b"PK\x03\x04 nothing", packed(**{"a.txt": "x"}), docx("<w:p>"),
    packed(**{"word/document.xml": '<!DOCTYPE a [<!ENTITY a "' + "x" * 1000 + '">' + "".join(
        f'<!ENTITY {b} "{f"&{a};" * 50}">' for a, b in zip("abcdef", "bcdefg", strict=True))
        + f']><w:document {W}><w:body><w:p><w:t>&g;</w:t></w:p></w:body></w:document>'}),
    xlsx("", **{"xl/_rels/workbook.xml.rels": "<broken"}),
], ids=["cut", "other", "open", "entities", "rels"])
def test_a_broken_document_is_an_answer(data):
    start = time.monotonic()
    head, _ = made("office", data)
    assert head["kind"] == "none" or not any(b.get("p") for b in head["blocks"])
    assert time.monotonic() - start < 20


def test_empty_tables_do_not_fill_the_memory_of_the_console():
    """Review: 15 KB of empty cells became 275 MB of HTML."""
    evil = docx(("<w:tbl><w:tr>" + "<w:tc/>" * 50 + "</w:tr>" + "<w:tr/>" * 299 + "</w:tbl>") * 2000)
    assert len(evil) < 50_000
    assert "no text" in preview.page("a.docx", evil, "en", 20, here)
    word = "<w:tc><w:p><w:t>x</w:t></w:p></w:tc>"
    full = docx(("<w:tbl><w:tr>" + word * 50 + "</w:tr>" + f"<w:tr>{word}</w:tr>" * 299 + "</w:tbl>") * 200)
    got = preview.page("a.docx", full, "en", 20, here)
    assert "Only the beginning" in got and len(got) < 1_000_000
    many = docx("<w:p><w:t>x</w:t></w:p>" * 100_000)
    got = preview.page("a.docx", many, "en", 20, here)
    assert "Only the beginning" in got and got.count("<p") < 5010


def test_deep_nesting_is_not_a_recursion():
    deep = "<w:x>" * 50_000 + "<w:t>deep</w:t>" + "</w:x>" * 50_000
    out = here(json.dumps({"kind": "office", "size": len(d := docx(f"<w:p>{deep}</w:p>"))}).encode() + b"\n" + d)
    assert json.loads(out)["kind"] in ("blocks", "none")


# --- the page of an answer -----------------------------------------------------------------------------------
def answer(head, body=b""):
    return lambda _r: json.dumps({"size": len(body), **head}).encode() + b"\n" + body


def test_the_answer_is_not_trusted():
    evil = "<script>x</script>"
    for head in ({"kind": "text", "text": evil}, {"kind": "table", "rows": [[evil]]},
                 {"kind": "blocks", "blocks": [{"p": evil}, {"sheet": evil, "hidden": True}, {"rows": [[evil], []]}]}):
        got = preview.page("a.txt", b"x", "en", 20, answer(head))
        assert "<script" not in got and "&lt;script&gt;" in got
    for bad in (answer({"kind": "image"}, b"<svg onload=x>"), answer({"kind": "image", "size": 9}, picture()),
                answer({"kind": "what"}), answer({"kind": "table", "rows": 5}), lambda _r: b"[]\n", lambda _r: b"junk\n",
                answer({"kind": "table", "rows": [5]}), lambda _r: b"[" * 200_000 + b"\n",
                answer({"kind": "table", "rows": [[""] * 3000] * 3000}), answer({"kind": "text", "text": "x" * 2_000_000}),
                answer({"kind": "blocks", "blocks": [{"p": "x"}] * 9000}),
                lambda _r: b'{"kind": "text", "text": "", "x": "' + b"x" * 5_000_000 + b'"}\n'):
        assert "does not answer" in preview.page("a.txt", b"x", "en", 20, bad)
    pages = answer({"kind": "image", "pages": float("inf")}, picture())
    assert "does not answer" in preview.page("a.pdf", b"%PDF-1", "en", 20, pages)
    preview.page("a.txt", b"x", "en", 20, answer({"kind": "text", "text": "\ud800"})).encode()
    assert "damaged" in preview.page("a.txt", b"x", "en", 20, lambda _r: b"")  # stopped by its limits

    def down(_r):
        raise ConnectionRefusedError
    assert "does not answer" in preview.page("a.txt", b"x", "en", 20, down)
    assert "too large" in preview.page("a.txt", b"x" * 1024 * 1025, "en", 1, down)
    assert "not shown" in preview.page("a.exe", b"MZ\0", "en", 1, down)


def test_no_more_than_two_at_once(app, session, vault, monkeypatch):
    monkeypatch.setattr(preview, "WAIT_SECONDS", 0.2)
    n = put(session, vault)
    login(app, "claude-admin")
    url = f"/quarantines/mail/{n}/body?file=0"
    with preview.turn(), preview.turn():
        r = app.get(url)
        assert r.status_code == 503 and "Other files are being opened" in r.text
    assert "data:image/png" in app.get(url).text  # nothing stays taken
    monkeypatch.setattr(preview, "WAIT_SECONDS", 60)
    taken = [preview._queue.acquire(blocking=False) for _ in range(8)]
    start = time.monotonic()
    try:
        assert all(taken) and app.get(url).status_code == 503
        assert time.monotonic() - start < 30  # a long queue is not joined
    finally:
        preview._queue.release(sum(taken))
    with pytest.raises(RuntimeError), preview.turn():
        raise RuntimeError
    assert app.get(url).status_code == 200


def test_the_reasons_are_translated():
    assert all(w in RU for w in preview.WHY.values())


# --- who sees it ---------------------------------------------------------------------------------------------
def letter() -> bytes:
    import base64
    part = ("--b\nContent-Type: {}\nContent-Disposition: attachment; filename=\"{}\"\nContent-Transfer-Encoding: base64\n\n{}\n")
    files = [("image/png", "photo.png", picture()), ("application/x-msdownload", "a.exe", b"MZ\0\0"),
             ("text/plain", "note.txt", b"attached <b>words</b>")]
    return ("From: a@b.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nBody\n"
            + "".join(part.format(t, n, base64.b64encode(d).decode()) for t, n, d in files) + "--b--\n").encode()


@pytest.fixture()
def app(engine, starter, vault, tmp_path):
    add_users(starter)
    s = SettingsService(starter)
    s.set("mail.relay_domains", "example.local", "test")
    s.set("quarantine.public_url", "https://gw.example.local", "test")
    return make_client(engine, vault, tmp_path, preview_ask=here)[0]


def put(session, vault, n=1, kind="spam", rcpt="u@example.local"):
    return qstore.put(session, vault, f"gw-{n}", letter(), [(rcpt, kind)], "a@b.example", "x", 6.0)[0].id


def test_the_administrator_opens_an_attachment_in_place(app, session, vault):
    n = put(session, vault)
    login(app, "claude-audit")
    base = f"/quarantines/mail/{n}"
    page = app.get(base).text
    assert f'href="{base}?file=0"' in page and f'href="{base}?file=2"' in page and "?file=1" not in page
    page = app.get(f"{base}?file=0").text
    assert f'src="{base}/body?file=0"' in page and "Back to the message" in page and "sandbox" in page
    r = app.get(f"{base}/body?file=0")
    assert r.status_code == 200 and "data:image/png;base64," in r.text
    csp = r.headers["content-security-policy"]
    assert csp.startswith("sandbox;") and "http" not in csp and "script" not in csp
    assert "attached &lt;b&gt;words&lt;/b&gt;" in app.get(f"{base}/body?file=2").text
    assert "not shown" in app.get(f"{base}/body?file=1").text
    for bad in ("3", "-1", "x", "9" * 30, "²"):
        assert app.get(f"{base}/body", params={"file": bad}).status_code == 404
        assert app.get(base, params={"file": bad}).status_code == 200


def test_a_user_only_when_the_setting_says_so(app, session, vault):
    n, other = put(session, vault), put(session, vault, 2, rcpt="other@example.local")
    url = links.portal_url(SettingsService(session), vault.key, "u@example.local")
    app.post(url.removeprefix("https://gw.example.local"))
    base = f"/portal/q/{n}"
    assert "photo.png" in app.get(base).text and "?file=" not in app.get(base).text
    assert app.get(f"{base}/body?file=0").status_code == 404  # off after the installation
    SettingsService(session).set("quarantine.preview_users", "on", "test")
    assert f'href="{base}?file=0"' in app.get(base).text
    assert "data:image/png" in app.get(f"{base}/body?file=0").text
    assert app.get(f"/portal/q/{other}/body?file=0").status_code == 404  # a letter of someone else
    qstore.delete(session, n, "test")
    assert app.get(f"{base}/body?file=0").status_code == 404


def test_never_with_a_virus(app, session, vault):
    n, marked = put(session, vault, kind="virus"), put(session, vault, 2)
    session.merge(Message(gw_id="gw-2", port=25, direction="in", env_from="a@b.example"))
    session.flush()
    session.add(Verdict(gw_id="gw-2", source="antivirus", result="virus", detail="Eicar"))
    session.commit()
    login(app, "claude-admin")
    for base in (f"/quarantines/virus/{n}", f"/quarantines/mail/{marked}"):
        assert "?file=" not in app.get(base).text and app.get(f"{base}/body?file=0").status_code == 404


def test_the_service_is_shut_in():
    unit = (Path(__file__).parents[1] / "deploy/systemd/mkmg-preview@.service").read_text(encoding="utf-8")
    for line in ("DynamicUser=yes", "PrivateNetwork=yes", "ProtectSystem=strict", "NoNewPrivileges=yes",
                 "RuntimeMaxSec=20", "MemoryMax=512M", "RestrictAddressFamilies=none",
                 "PrivatePIDs=yes", "LimitFSIZE=0", "CapabilityBoundingSet="):
        assert line in unit.splitlines()
    assert "/etc/mkmg" in unit.split("InaccessiblePaths=")[1].split("\n")[0]
