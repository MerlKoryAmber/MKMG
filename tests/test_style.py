"""The look of the console (ADR-0050): what breaks silently in CSS — a name nobody defines, a colour that a theme
does not reach, a part that would be cut on paper or on a phone."""

from __future__ import annotations

import re
from importlib import resources

import pytest

STATIC = resources.files("gw.web") / "static"
OWN = ("style.css", "mailbox.css")


def _css(name: str) -> str:
    return re.sub(r"/\*.*?\*/", "", (STATIC / name).read_text(encoding="utf-8"), flags=re.S)


@pytest.mark.parametrize("name", OWN)
def test_every_token_is_defined(name):
    known = set()
    for f in (*OWN, "mk-themes/themes.css"):
        known |= set(re.findall(r"(--[\w-]+)\s*:", _css(f)))
    used = {m[1] for m in re.finditer(r"var\((--[\w-]+)\s*\)", _css(name))}
    assert used - known == set()


def test_colours_come_from_the_theme():
    """Own colours only in :root (chart series, the banner) and black or white with a meaning."""
    for name in OWN:
        body = _css(name).split("\n}\n", 1)[1] if name == "style.css" else _css(name)
        assert set(re.findall(r"#[0-9a-fA-F]{3,8}\b", body)) <= {"#fff", "#000", "#666"}, name


def test_every_theme_is_everywhere():
    """A theme missing in one of the places is either not offered or falls back to Standard without a word."""
    from gw.settings.registry import get_def
    from gw.web.core import THEMES
    from gw.web.pages_config import CHOICE_LABELS

    ids = [t for t, _ in THEMES]
    assert list(get_def("ui.default_theme").choices) == ids and len(ids) == 7
    assert {t: CHOICE_LABELS[t] for t in ids} == dict(THEMES)
    order = re.search(r"cfg\.order \|\| \[([^\]]*)\]", (STATIC / "mk-themes/theme.js").read_text(encoding="utf-8"))[1]
    assert re.findall(r'"(\w+)"', order) == ids
    css = _css("mk-themes/themes.css")
    for t in ids:
        assert f':root[data-theme="{t}"] {{' in css, t
    for picture in set(re.findall(r'url\("/static/([^"]+)"\)', css)):
        assert (STATIC / picture).is_file(), picture


def test_the_picture_of_aurora_is_credited():
    """CC BY 4.0: the author is named wherever the picture is shown, in the console and at sign-in."""
    css = _css("mk-themes/themes.css")
    for place in (".mk-themed-body::after", ".login-page::after"):
        rule = re.search(re.escape(f':root[data-theme="aurora"] {place}') + r" \{([^}]*)\}", css)[1]
        assert "NASA, ESA, CSA, and STScI (CC BY 4.0)" in rule


def test_words_stay_readable_under_the_mouse():
    """button:hover carries the colour of the words of a solid button and wins over a class: a quiet one names its own."""
    for name in OWN:
        for what, rule in re.findall(r"([^{}\n]*-(?:btn|item)[^{}]*:hover[^{}]*)\{([^}]*)\}", _css(name)):
            assert "background" not in rule or "background: none" in rule or "color:" in rule.replace("background-color:", ""), (name, what.strip())


def test_braces_match():
    for name in OWN:
        css = _css(name)
        assert css.count("{") == css.count("}"), name


def test_only_the_content_scrolls_and_the_page_on_a_phone():
    css = _css("style.css")
    content = re.search(r"^\.content \{([^}]*)\}", css, re.M)[1]
    assert "overflow: auto" in content and "position: relative" in content  # hidden file fields stay inside
    phone = css.split("@media (max-width: 960px)")[1]
    assert ".content { overflow: visible" in phone
    assert "@media print" in css


def test_every_page_has_the_icon():
    pages = resources.files("gw.web") / "templates"
    whole = [f for f in pages.iterdir() if "<title>" in f.read_text(encoding="utf-8")]
    assert len(whole) >= 5
    for f in whole:
        assert '{% include "favicon.html" %}' in f.read_text(encoding="utf-8"), f.name
    links = re.findall(r'href="/static/([^?"]+)', (pages / "favicon.html").read_text(encoding="utf-8"))
    assert len(links) == 5 and all((STATIC / name).is_file() for name in links)


def test_the_icon_opens_without_sign_in(engine, vault, tmp_path):
    from console_support import make_client

    client = make_client(engine, vault, tmp_path)[0]
    assert client.get("/favicon.ico").content[:4] == b"\0\0\1\0"
    assert client.get("/login").text.count('rel="icon"') == 4
