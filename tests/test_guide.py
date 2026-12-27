"""The guide in the console (gw.web.pages_guide): administrators only, every link and picture of docs/guide works."""

from __future__ import annotations

import html
import re
import tomllib
from pathlib import Path
from urllib.parse import unquote

import pytest

from console_support import add_users, login, make_client
from gw.web import pages_guide

GUIDE = Path(__file__).resolve().parents[1] / "docs" / "guide"
PAGES = sorted(f.stem for f in GUIDE.glob("*.md"))
BUTTON = 'class="topbar-link"'


@pytest.fixture()
def client(engine, starter, vault, tmp_path):
    add_users(starter)
    starter.commit()
    return make_client(engine, vault, tmp_path)[0]


def test_only_an_administrator_sees_and_opens_it(client):
    for path in ("/guide", "/guide/rules", "/guide/img/rules.png"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/login"), path
    for name in ("claude-qmanager", "claude-audit", "claude-helpdesk"):
        assert login(client, name).status_code == 303
        home = client.get("/dashboard")
        assert "user-menu-btn" in home.text and BUTTON not in home.text, name
        for path in ("/guide", "/guide/rules", "/guide/img/rules.png"):
            assert client.get(path).status_code == 403, (name, path)
        client.cookies.clear()
    assert login(client, "claude-admin", lang="ru").status_code == 303
    top = client.get("/guide").text.split("<header")[1].split("</header>")[0]
    assert top.index(BUTTON) < top.index("user-menu-btn") and "Инструкция" in top and 'href="/guide"' in top


def test_every_link_and_picture_opens(client):
    login(client, "claude-admin")
    seen = {}
    for name in PAGES:
        url = "/guide" if name == "README" else f"/guide/{name}"
        r = client.get(url)
        assert r.status_code == 200, url
        seen[url] = r.text.split('<article class="guide-text">')[1].split("</article>")[0]
    for url, text in seen.items():
        assert all('width="' in i and 'height="' in i for i in re.findall(r"<img[^>]*>", text)), url
        assert "&lt;img" not in text and ".md" not in "".join(re.findall(r'href="([^"]*)"', text)), url
        for to in re.findall(r'(?:href|src)="([^"]+)"', text):
            to = html.unescape(to)
            if to.startswith("https://"):
                continue
            path, _, mark = to.partition("#")
            if path.startswith("/guide/img/"):
                r = client.get(path)
                assert r.status_code == 200 and r.headers["content-type"] == "image/png", (url, to)
                continue
            assert (path or url) in seen, (url, to)
            if mark:
                assert f'id="{unquote(mark)}"' in seen[path or url], (url, to)
    contents = client.get("/guide").text.split('class="guide-contents"')[1].split("</nav>")[0]
    assert set(re.findall(r'href="([^"]+)"', contents)) == set(seen)


def test_pictures_of_the_guide_are_all_used():
    used = {n for f in GUIDE.glob("*.md") for n in re.findall(r"img/([\w-]+\.png)", f.read_text(encoding="utf-8"))}
    assert used == {f.name for f in (GUIDE / "img").glob("*.png")}


@pytest.mark.parametrize("path", ["/guide/none", "/guide/..%2f..%2fREADME", "/guide/img/none.png",
                                  "/guide/img/..%2frules.md", "/guide/img/..%5crules.md", "/guide/rules.md",
                                  "/guide/" + "x" * 300, "/guide/img/" + "x" * 300 + ".png"])
def test_nothing_else_is_given_out(client, path):
    login(client, "claude-admin")
    assert client.get(path).status_code == 404


def test_markup_of_a_file_stays_text(tmp_path, monkeypatch):
    (tmp_path / "x.md").write_text("# T\n\n<script>1</script> [a](javascript:alert) [b](../adr/1.md) [c](x.md#z)\n",
                                   encoding="utf-8")
    monkeypatch.setattr(pages_guide, "folder", lambda: tmp_path)
    title, text = pages_guide.page.__wrapped__("x")
    assert title == "T" and "<script" not in text and "javascript:alert\"" not in text and "../adr" not in text
    assert '<a href="/guide/x#z">c</a>' in text


def test_the_package_carries_it():
    conf = tomllib.loads((GUIDE.parents[1] / "pyproject.toml").read_text(encoding="utf-8"))
    assert conf["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"] == {"docs/guide": "gw/web/guide"}
