"""The lab gate by sections (scripts/verify.sh --only): each has what it needs; tests for a change (tools)."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(path: str):
    spec = importlib.util.spec_from_file_location(Path(path).stem, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


part = _load("scripts/verify_part.py")
tests = _load("tools/run_tests.py")
GATE = (ROOT / "scripts/verify.sh").read_text(encoding="utf-8")
HEAD, SECTIONS, TAIL = part.split(GATE)
SOURCED = {"access_section": "verify-access.sh", "direct_section": "verify-direct.sh"}
# in programs of other languages between quotes: a sed address, names of Python
OTHER_LANGUAGE = {("stage 5", "p"), ("ADR-0044", "rcpt"), ("150 recipients", "got")}
DEFINED = re.compile(r"(?<![\w$.{-])([A-Za-z_]\w*)(?:\(\)|\[[^\]]*\]=|\+?=(?!=))|\bfor (\w+) in\b"
                     r"|\bread (?:-\w+ )*((?:\w+[ \t]?)+)|\b(?:local|declare)(?: -\w+)* ((?:\w+[ \t]?)+)")


def _shell(text: str) -> str:
    """Without the programs in other languages: their names are not ours."""
    text = re.sub(r"<<-?'(\w+)'.*?^\1$", "", text, flags=re.S | re.M)
    for call, name in SOURCED.items():
        if re.search(rf"^{call}$", text, re.M):
            text += (ROOT / "scripts" / name).read_text(encoding="utf-8")
    return text


def _defined(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for m in DEFINED.finditer(text):
        for name in " ".join(g for g in m.groups() if g).split():
            out.setdefault(name, m.start())
    return out


def _taken(text: str, name: str, function: bool) -> int:
    """Where the name is used first, -1: nowhere."""
    use = rf"\$\{{?[#!]?{name}\b"
    if function:
        use += rf"|(?:^|[;(&|!]|\b(?:do|then|else))[ \t]*{name}(?=[ \t;)]|$)"
    m = re.search(use, text, re.M)
    return m.start() if m else -1


def test_a_section_takes_nothing_from_one_that_may_be_left_out():
    functions = set(re.findall(r"^\s*(\w+)\(\)", _shell(GATE), re.M))
    always = set(_defined(_shell(HEAD)))
    made: dict[str, set[int]] = {}
    wrong = []
    for i, (name, body) in enumerate(SECTIONS):
        text = _shell(body)
        own = _defined(text)
        with_it = set(part.choose(SECTIONS, [name])) if not name.startswith(part.WHOLE) else set(range(i))
        for var, by in made.items():
            at = _taken(text, var, var in functions)
            if at >= 0 and at < own.get(var, len(text) + 1) and not by & with_it \
                    and not any(name.startswith(s) and var == v for s, v in OTHER_LANGUAGE):
                wrong.append(f"{name[:50]}: {var} is made in {[SECTIONS[j][0][:40] for j in sorted(by)]}")
        for var in set(own) - always:
            made.setdefault(var, set()).add(i)
    assert not wrong, "\n".join(wrong)


def test_a_part_keeps_the_beginning_the_order_and_the_cleanup(tmp_path):
    assert HEAD + "".join(b for _n, b in SECTIONS) + TAIL == GATE
    out = tmp_path / "part.sh"
    assert part.main([str(ROOT / "scripts/verify.sh"), "--only", "ADR-0038, adr-0034", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert text.startswith(HEAD) and text.endswith(TAIL) and "trap cleanup EXIT" in HEAD
    names = [n for n, _b in part.split(text)[1]]
    assert [n[:8] for n in names] == ["ADR-0034", "ADR-0038"]


def test_a_needed_section_comes_too_and_a_wrong_word_is_told():
    sections = [("one", ""), ("two", "echo\n#needs: one\n"), ("count: 3", "")]
    assert part.choose(sections, ["two"]) == [0, 1]
    for word in ("three", "count"):
        with pytest.raises(SystemExit):
            part.choose(sections, [word])
    for _name, body in SECTIONS:
        for word in part.needs(body):
            assert part.choose(SECTIONS, [word])


def test_the_file_goes_with_the_gate():
    assert "verify_part.py" in (ROOT / "tools/package.ps1").read_text(encoding="utf-8")


# --- tests for a change ------------------------------------------------------------------------------------
def test_a_change_of_one_part_picks_its_tests():
    files, why = tests.pick(["src/gw/transfer/plan.py"])
    assert not why and "tests/test_transfer.py" in files and "tests/test_backup.py" not in files
    files, why = tests.pick(["src/gw/web/templates/transfer.html"])
    assert not why and {"tests/test_transfer.py", "tests/test_i18n.py", "tests/test_ui_display.py"} <= files
    assert tests.pick(["docs/guide/import.md"]) == ({"tests/test_guide.py"}, "")
    assert tests.pick(["docs/SKELETON.md", "CHANGELOG.md", "tools/ver" + "ify.ps1"]) == (set(), "")
    assert tests.pick(["tests/test_i18n.py"]) == ({"tests/test_i18n.py"}, "")


@pytest.mark.parametrize("path", [
    "src/gw/mail/postfix.py", "src/gw/db/models.py", "src/gw/web/auth.py", "src/gw/web/core.py", "src/gw/rootreq.py",
    "scripts/install.sh", "pyproject.toml", "tests/conftest.py", "src/gw/settings/registry.py", "something/new." + "xyz"])
def test_a_change_of_common_ground_runs_everything(path):
    assert tests.pick([path])[1]


def test_what_no_test_names_runs_everything():
    assert tests.pick(["src/gw/never_heard_of.py"])[1]
