"""The guide with pictures inside the console, for administrators: the files of docs/guide, shown as pages.

The package carries them as ``gw/web/guide`` (pyproject.toml); a working copy reads docs/guide.
"""

from __future__ import annotations

import re
from functools import lru_cache
from importlib import resources
from pathlib import Path
from urllib.parse import unquote

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse
from markdown_it import MarkdownIt
from markupsafe import Markup
from starlette.exceptions import HTTPException

from gw.web.core import need, render

router = APIRouter()
ROOT = "/guide"
START = "README"
PAGE = re.compile(r"(?:\./)?([\w-]{1,64})\.md(#.*)?")
PICTURE = re.compile(r"img/([\w-]{1,64}\.png)")


def folder() -> Path:
    packed = Path(str(resources.files("gw.web") / "guide"))
    return packed if packed.is_dir() else Path(__file__).resolve().parents[3] / "docs" / "guide"


def _anchor(text: str) -> str:
    """The same as on GitHub: links inside the files are written for it."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def _address(href: str) -> str | None:
    """Where a link of a file leads in the console; None — nowhere: the file is not in the package."""
    if href.startswith(("https://", "http://", "#")):
        return href
    m = PAGE.fullmatch(href)
    if not m or not (folder() / f"{m[1]}.md").is_file():
        return None
    return (ROOT if m[1] == START else f"{ROOT}/{m[1]}") + (m[2] or "")


def _size(file: Path) -> dict[str, str]:
    """Width and height out of the PNG header: the page keeps its height while they load."""
    head = file.read_bytes()[:24] if file.is_file() else b""
    if head[:8] != b"\x89PNG\r\n\x1a\n":
        return {}
    return {"width": str(int.from_bytes(head[16:20])), "height": str(int.from_bytes(head[20:24]))}


def _links(tokens: list) -> list:
    out, kept = [], []
    for t in tokens:
        if t.type == "link_open":
            to = _address(unquote(str(t.attrs["href"])))
            kept.append(to is not None)
            if to is None:
                continue
            t.attrs["href"] = to
            if to.startswith("http"):
                t.attrs.update(target="_blank", rel="noopener noreferrer")
        elif t.type == "link_close" and not kept.pop():
            continue
        elif t.type == "image" and (m := PICTURE.fullmatch(str(t.attrs["src"]))):
            t.attrs.update(src=f"{ROOT}/img/{m[1]}", loading="lazy", **_size(folder() / "img" / m[1]))
        out.append(t)
    return out


def _picture(self, tokens, idx, options, env) -> str:
    """A picture opens in full size in its own tab."""
    t = tokens[idx]
    t.attrs["alt"] = self.renderInlineAsText(t.children or [], options, env)
    img = self.renderToken(tokens, idx, options, env)
    return Markup('<a href="{}" target="_blank" rel="noopener">{}</a>').format(t.attrs["src"], Markup(img))


@lru_cache(maxsize=64)
def page(name: str) -> tuple[str, Markup]:
    """(title, text). The files come with the release, so a page is made once."""
    md = MarkdownIt("commonmark", {"html": False}).enable("table")
    md.add_render_rule("image", _picture)
    tokens = md.parse((folder() / f"{name}.md").read_text(encoding="utf-8"))
    title = name
    if tokens and tokens[0].type == "heading_open" and tokens[0].tag == "h1":
        title, tokens = tokens[1].content, tokens[3:]
    for i, t in enumerate(tokens):
        if t.type == "heading_open":
            t.attrs["id"] = _anchor(tokens[i + 1].content)
        elif t.type == "inline" and t.children:
            t.children = _links(t.children)
    return title, Markup(md.renderer.render(tokens, md.options, {}))


@lru_cache(maxsize=1)
def contents() -> tuple[tuple[str, str], ...]:
    """(address, title) in the order of the first page; what it does not name goes last."""
    text = (folder() / f"{START}.md").read_text(encoding="utf-8")
    there = sorted(f.stem for f in folder().glob("*.md") if f.stem != START)
    named = [n for n in dict.fromkeys(re.findall(r"\]\(([\w-]+)\.md", text)) if n in there]
    return tuple((f"{ROOT}/{n}", page(n)[0]) for n in dict.fromkeys(named + there))


def _show(request: Request, name: str):
    p = need(request, "guide")
    if not re.fullmatch(r"[\w-]{1,64}", name) or not (folder() / f"{name}.md").is_file():
        raise HTTPException(404)
    title, text = page(name)
    return render(request, "guide.html", p, title, text=text, contents=contents(), start=ROOT)


@router.get(ROOT)
def guide_start(request: Request):
    return _show(request, START)


@router.get(ROOT + "/{name}")
def guide_page(request: Request, name: str):
    return _show(request, name)


@router.get(ROOT + "/img/{name}")
def guide_picture(request: Request, name: str):
    need(request, "guide")
    file = folder() / "img" / name
    if not PICTURE.fullmatch(f"img/{name}") or not file.is_file():
        raise HTTPException(404)
    return FileResponse(file, media_type="image/png", headers={"Cache-Control": "private, max-age=3600"})
