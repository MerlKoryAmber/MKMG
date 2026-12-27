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
