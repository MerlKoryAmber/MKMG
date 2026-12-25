"""The libraries the installer takes are named exactly, with checksums."""

import re
import tomllib
from importlib import metadata
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).parents[1]
LOCKS = ROOT / "src/gw/locks"
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def locked(name):
    """name → (version, number of checksums)."""
    out = {}
    text = (LOCKS / name).read_text(encoding="utf-8").replace("\\\n", " ")
    for line in text.splitlines():
        if line.strip():
            m = re.match(r"([\w.\-]+)(?:\[[\w,]+\])?==([^\s;]+)", line)
            assert m, line[:80]
            out[canonicalize_name(m[1])] = (m[2], len(re.findall(r"--hash=sha256:[0-9a-f]{64}", line)))
    return out


@pytest.mark.parametrize(("name", "wanted"), [
    ("run.txt", PROJECT["project"]["dependencies"]), ("build.txt", PROJECT["build-system"]["requires"])])
def test_every_library_is_locked_with_checksums(name, wanted):
    have = locked(name)
    assert all(n for _v, n in have.values())
    for text in wanted:  # after a change of pyproject.toml: tools/lock.ps1
        r = Requirement(text)
        assert r.specifier.contains(have[canonicalize_name(r.name)][0]), text


def test_the_tests_run_on_what_is_shipped():
    have = {n: v for n, (v, _h) in locked("run.txt").items()}
    here = {}
    for n in have:
        try:
            here[n] = metadata.version(n)
        except metadata.PackageNotFoundError:
            continue  # of another system
    assert {n: v for n, v in here.items() if v != have[n]} == {}


def test_the_installer_takes_nothing_unchecked():
    text = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
    calls = [ln for ln in text.splitlines() if re.search(r'pip[\d.]*"? (install|wheel|download)|"\$\{PIP\[@\]\}"', ln) and "PIP=(" not in ln]
    assert len(calls) == 5
    assert text.count("--no-cache-dir") == 3  # a library built earlier with unchecked tools is not taken
    for ln in calls:
        assert "--require-hashes" in ln or "--no-index" in ln or "--no-build-isolation --no-deps" in ln, ln
