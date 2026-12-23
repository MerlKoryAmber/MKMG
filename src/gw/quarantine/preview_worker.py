"""Makes a picture or plain text of one attachment (ADR-0037); runs alone, one process for one file.

systemd (``mkmg-preview.socket``) starts it as a user of its own without the network, the database, the keys
and the mail: whatever a hostile file does to Pillow or poppler stays in here. Standard library and Pillow
only.

In: a line of JSON ``{"kind", "size", "ru"}``, then the file. Out: a line of JSON, then a picture if any:
``{"kind": "image", "size", "pages"}``, ``{"kind": "text", "text", "cut"}``,
``{"kind": "table", "rows", "cut"}``,
``{"kind": "blocks", "blocks", "cut"}`` or ``{"kind": "none", "why": "broken" | "password"}``.
"""

from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta
from xml.etree import ElementTree as ET

MAX_TEXT = 200_000  # characters given back
MAX_ROWS, MAX_COLS, MAX_SHEETS = 300, 50, 10
MAX_STRINGS = 20_000_000  # characters of the string table of a workbook
MAX_PIXELS = 60_000_000
SIDE = 1600  # the longer side of a picture given back
FORMATS = ("PNG", "JPEG", "GIF", "BMP", "WEBP")
TOOLS = "/usr/bin/"
TOOL_SECONDS = 15


class Unseen(Exception):
    """Nothing to show; the text says why."""


# --- pictures and PDF --------------------------------------------------------------------------------------
def image(data: bytes) -> tuple[dict, bytes]:
    from PIL import Image, ImageOps

    with Image.open(io.BytesIO(data), formats=FORMATS) as im:  # reads the header only
        if im.width * im.height > MAX_PIXELS:
            raise Unseen("broken")
        im.draft("RGB", (SIDE, SIDE))
        im.thumbnail((SIDE, SIDE))
        im = ImageOps.exif_transpose(im).convert("RGBA")
        page = Image.new("RGB", im.size, "white")
        page.paste(im, mask=im.getchannel("A"))
    out = io.BytesIO()
    page.save(out, "PNG")
    if out.tell() > 1024 * 1024:  # a photo
        out = io.BytesIO()
        page.save(out, "JPEG", quality=88)
    return {"kind": "image"}, out.getvalue()


def _tool(argv: list[str], data: bytes) -> bytes:
    done = subprocess.run([TOOLS + argv[0], *argv[1:]], input=data, capture_output=True,
                          timeout=TOOL_SECONDS)
    if done.returncode or not done.stdout:
        raise Unseen("password" if b"ncorrect password" in done.stderr else "broken")
    return done.stdout


def pdf(data: bytes) -> tuple[dict, bytes]:
    """The first page as a picture: scripts, forms and links of the file are not in it."""
    pages = re.search(rb"^Pages:\s+(\d+)", _tool(["pdfinfo", "-"], data), re.M)
    page = _tool(["pdftoppm", "-f", "1", "-l", "1", "-singlefile", "-scale-to", str(SIDE), "-png", "-"], data)
    return {"kind": "image", "pages": int(pages[1]) if pages else 1}, page


# --- text --------------------------------------------------------------------------------------------------
def decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    for charset in ("utf-8-sig", "cp1251"):
        try:
            return data.decode(charset)
        except ValueError:
            continue
    return data.decode("utf-8", "replace")


def text(data: bytes) -> tuple[dict, bytes]:
    got = decode(data[:MAX_TEXT * 4])
    cut = len(got) > MAX_TEXT or len(data) > MAX_TEXT * 4
    return {"kind": "text", "text": got[:MAX_TEXT], "cut": cut}, b""


def table(data: bytes) -> tuple[dict, bytes]:
    """CSV; the separator is the one seen most in the first line."""
    got = decode(data[:MAX_TEXT * 4])
    cut = len(got) > MAX_TEXT or len(data) > MAX_TEXT * 4
    got = got[:MAX_TEXT]
    first = got.lstrip().split("\n", 1)[0]
    by = max(";,\t|", key=first.count)
    if not first.count(by):
        return text(data)
    csv.field_size_limit(MAX_TEXT)
    rows: list[list[str]] = []
    for row in csv.reader(io.StringIO(got, newline=""), delimiter=by):
        if len(rows) >= MAX_ROWS:
            cut = True
            break
        cut = cut or len(row) > MAX_COLS
        rows.append(row[:MAX_COLS])
    return {"kind": "table", "rows": rows, "cut": cut}, b""


# --- Word and Excel ----------------------------------------------------------------------------------------
def _name(el: ET.Element) -> str:
    return el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else ""


def _attr(el: ET.Element, name: str) -> str:
    return next((v for k, v in el.attrib.items() if k.rsplit("}", 1)[-1] == name), "")


class Budget:
    """How much more may be given back."""

    def __init__(self) -> None:
        self.left, self.cut = MAX_TEXT, False

    def take(self, got: str) -> str:
        if len(got) > self.left:
            self.cut = True
            got = got[:self.left]
        self.left -= len(got)
        return got


def _words(el: ET.Element) -> str:
    """The text of a paragraph or a cell, in order; a loop, not a recursion: the nesting is the sender's."""
    out: list[str] = []
    todo: list[ET.Element | str] = [el]
    while todo:
        it = todo.pop()
        if isinstance(it, str):
            out.append(it)
            continue
        name = _name(it)
        if name == "t":
            out.append(it.text or "")
        elif name == "tab" and not len(it) and _attr(it, "pos") == "":
            out.append("\t")
        elif name in ("br", "cr"):
            out.append("\n")
        elif name not in ("Fallback", "delText", "instrText", "rPh"):  # Fallback: the same text once more
            if name == "p" and it is not el:
                todo.append("\n")
            todo.extend(reversed(it))
    return "".join(out).strip("\n")


def _blocks(el: ET.Element, budget: Budget) -> list[dict]:
    name = _name(el)
    if name == "p":
        got = _words(el)
        listed = any(_name(x) == "numPr" for ppr in el if _name(ppr) == "pPr" for x in ppr)
        return [{"p": budget.take(("• " if listed else "") + got)}] if got.strip() else []
    if name == "tbl":
        rows = [[budget.take(_words(c)) for c in row if _name(c) == "tc"][:MAX_COLS]
                for row in el if _name(row) == "tr"]
        budget.cut = budget.cut or len(rows) > MAX_ROWS
        return [{"rows": rows[:MAX_ROWS]}]
    if name in ("sdt", "sdtContent", "customXml", "ins", "smartTag"):
        out, todo = [], list(reversed(el))
        while todo:
            it = todo.pop()
            if _name(it) in ("p", "tbl"):
                out += _blocks(it, budget)
            else:
                todo.extend(reversed(it))
        return out
    return []


def _main_part(z: zipfile.ZipFile, usual: str, what: bytes) -> str:
    """The main part by its usual name, else by the list of types."""
    if usual in z.namelist():
        return usual
    with z.open("[Content_Types].xml") as f:
        types = f.read(1024 * 1024)
    for m in re.finditer(rb"<Override\b[^>]*>", types):
        if what in m[0] and b"main+xml" in m[0] and (part := re.search(rb'PartName="/([^"]+)"', m[0])):
            return part[1].decode("utf-8", "replace")
    raise Unseen("broken")


def office(data: bytes, ru: bool = False) -> tuple[dict, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        try:
            part = _main_part(z, "word/document.xml", b"wordprocessingml")
        except (Unseen, KeyError):
            return _workbook(z, ru)
        return _document(z, part)


def _document(z: zipfile.ZipFile, part: str) -> tuple[dict, bytes]:
    budget, blocks, path = Budget(), [], []
    with z.open(part) as f:
        for event, el in ET.iterparse(f, ("start", "end")):
            if event == "start":
                path.append(el)
                continue
            path.pop()
            if path and _name(path[-1]) == "body" and len(path) == 2:
                blocks += _blocks(el, budget)
                path[-1].clear()
                if not budget.left:
                    budget.cut = True
                    break
    return {"kind": "blocks", "blocks": blocks, "cut": budget.cut}, b""


def _strings(z: zipfile.ZipFile, part: str) -> list[str]:
    out, left = [], MAX_STRINGS
    if part not in z.namelist():
        return out
    with z.open(part) as f:
        root = None
        for event, el in ET.iterparse(f, ("start", "end")):
            root = el if root is None else root
            if event == "end" and _name(el) == "si":
                out.append(_words(el)[:32768])
                root.clear()
                left -= len(out[-1]) + 50
                if left < 0:
                    break
    return out


def _date_styles(z: zipfile.ZipFile, part: str) -> list[bool]:
    """For each cell style: whether the number in the cell is a date."""
    if part not in z.namelist():
        return []
    with z.open(part) as f:
        root = ET.fromstring(f.read(8 * 1024 * 1024))
    own, out = {}, []
    for el in root.iter():
        if _name(el) == "numFmt":
            code = re.sub(r'"[^"]*"|\[[^\]]*\]|\\.', "", _attr(el, "formatCode"))
            own[_attr(el, "numFmtId")] = bool(re.search(r"[dmyhsдмгч]", code, re.I)) and "General" not in code
    for group in root:
        if _name(group) == "cellXfs":
            for xf in group:
                n = _attr(xf, "numFmtId")
                out.append(own.get(n, n.isdigit() and (14 <= int(n) <= 22 or 45 <= int(n) <= 47)))
    return out


def _value(c: ET.Element, strings: list[str], dates: list[bool], base: datetime, ru: bool) -> str:
    kind = _attr(c, "t")
    if kind == "inlineStr":
        return _words(c)
    v = next((x.text or "" for x in c if _name(x) == "v"), "")
    if kind == "s":
        return strings[int(v)] if v.isdigit() and int(v) < len(strings) else ""
    if kind == "b":
        return "TRUE" if v == "1" else "FALSE"
    if kind in ("str", "e") or not v:
        return v
    try:
        number, style = float(v), _attr(c, "s")
        if style.isdigit() and int(style) < len(dates) and dates[int(style)] and 0 <= number < 2_958_466:
            at = base + timedelta(seconds=round(number * 86400))
            day, clock = at.strftime("%d.%m.%Y" if ru else "%Y-%m-%d"), at.strftime("%H:%M")
            return clock if number < 1 else day if number == int(number) else f"{day} {clock}"
        return f"{number:.12g}" if "." in v or "e" in v.lower() else v
    except (ValueError, OverflowError):
        return v


def _column(ref: str) -> int:
    n = 0
    for ch in re.match(r"[A-Z]{0,3}", ref)[0]:
        n = n * 26 + ord(ch) - 64
    return n - 1


def _workbook(z: zipfile.ZipFile, ru: bool) -> tuple[dict, bytes]:
    book = _main_part(z, "xl/workbook.xml", b"spreadsheetml")
    home = book.rpartition("/")[0]
    prefix = home + "/" if home else ""
    with z.open(book) as f:
        root = ET.fromstring(f.read(8 * 1024 * 1024))
    with z.open(f"{prefix}_rels/{book.rpartition('/')[2]}.rels") as f:
        rels = {_attr(r, "Id"): _attr(r, "Target") for r in ET.fromstring(f.read(8 * 1024 * 1024))}
    base = datetime(1899, 12, 30)
    if any(_name(x) == "workbookPr" and _attr(x, "date1904") in ("1", "true") for x in root):
        base = datetime(1904, 1, 1)
    strings, dates = _strings(z, prefix + "sharedStrings.xml"), _date_styles(z, prefix + "styles.xml")
    sheets = [s for group in root if _name(group) == "sheets" for s in group]
    budget, blocks = Budget(), []
    budget.cut = len(sheets) > MAX_SHEETS
    for sheet in sheets[:MAX_SHEETS]:
        target = rels.get(next((v for k, v in sheet.attrib.items() if k.endswith("}id")), ""), "")
        part = target.lstrip("/") if target.startswith("/") else prefix + target
        if part not in z.namelist() or "worksheet" not in part:  # a sheet that is a chart
            continue
        blocks.append({"sheet": budget.take(_attr(sheet, "name")), "hidden": _attr(sheet, "state") != ""
                       and _attr(sheet, "state") != "visible"})
        with z.open(part) as f:
            blocks.append({"rows": _rows(f, budget, lambda c: _value(c, strings, dates, base, ru))})
    return {"kind": "blocks", "blocks": blocks, "cut": budget.cut}, b""


def _rows(f, budget: Budget, value) -> list[list[str]]:
    rows, path = [], []
    for event, el in ET.iterparse(f, ("start", "end")):
        if event == "start":
            path.append(el)
            continue
        path.pop()
        if _name(el) != "row":
            continue
        row: list[str] = []
        for c in el:
            if _name(c) != "c":
                continue
            at = _column(_attr(c, "r")) if _attr(c, "r") else len(row)
            got = value(c)
            if at >= MAX_COLS or at < len(row):
                budget.cut = budget.cut or bool(got)
                continue
            row += [""] * (at - len(row)) + [budget.take(got)]
        if path:
            path[-1].clear()
        if any(row):
            rows.append(row)
        if len(rows) >= MAX_ROWS or not budget.left:
            budget.cut = True
            break
    return rows


# --- the process -------------------------------------------------------------------------------------------
def handle(job: dict, data: bytes) -> tuple[dict, bytes]:
    makers = {"image": image, "pdf": pdf, "text": text, "table": table,
              "office": lambda d: office(d, bool(job.get("ru")))}
    try:
        return makers[job["kind"]](data)
    except Unseen as exc:
        return {"kind": "none", "why": str(exc)}, b""
    except Exception as exc:  # noqa: BLE001 — anything can come out of a hostile file
        print(f"preview: {type(exc).__name__}", file=sys.stderr)
        return {"kind": "none", "why": "broken"}, b""


def main() -> None:
    job = json.loads(sys.stdin.buffer.readline(4096))
    data = sys.stdin.buffer.read(int(job["size"]))
    head, body = handle(job, data)
    out = sys.stdout.buffer
    out.write(json.dumps({**head, "size": len(body)}).encode() + b"\n" + body)
    out.flush()


if __name__ == "__main__":
    main()
