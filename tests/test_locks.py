"""The libraries the installer takes are named exactly, with checksums."""

import hashlib
import re
import shutil
import subprocess
import sys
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


def test_a_first_installation_takes_nothing_unchecked():
    text = "".join((ROOT / "scripts" / n).read_text(encoding="utf-8") for n in ("install.sh", "install-libs.sh"))
    fresh = text[text.index("build_fresh() {"):text.index("fresh_release() {")]  # an update: the newest ones, on purpose
    text = text.replace(fresh, "")
    calls = [ln for ln in text.splitlines() if re.search(r'pip[\d.]*"? (install|wheel|download)|"\$\{pip\[@\]\}"', ln) and "pip=(" not in ln]
    assert len(calls) == 5
    assert text.count("--no-cache-dir") == 3  # a library built earlier with unchecked tools is not taken
    for ln in calls:
        assert "--require-hashes" in ln or "--no-index" in ln or "--no-build-isolation --no-deps" in ln, ln


FAKE = """
log() { echo "LOG $*"; }; PREFIX="$T"; VERSION=1; WHEEL_SHA=aaaaaaaaaaaabbbb; WHEEL=w; source "$ROOT/scripts/install-libs.sh"
old="$T/releases/old"; mkdir -p "$old"; echo "$OLD" > "$old/.wheel.sha256"; ln -s "$old" "$T/current"
listed_release() { REL="$T/releases/listed"; }
build_fresh() { [[ "$FITS" == 1 ]] && mkdir -p "$1" && echo "$WHEEL_SHA" > "$1/.wheel.sha256"; }
libs_of() { [[ "$1" == "$old" ]] && printf 'a==1\\nb==1\\n' || printf 'a==1\\n%s\\n' "$NEW"; }
fresh_release; echo "REL ${REL##*/}"; echo "NOTE $LIB_EN"; [[ -z "$TRY" ]] || echo TRY
"""
SAME, OTHER = "aaaaaaaaaaaabbbb", "cccc"


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("bash"), reason="needs bash of Linux")
@pytest.mark.parametrize(("old", "fits", "new", "held", "rel", "note", "marked"), [
    (SAME, 1, "b==2", "", "1-aaaaaaaaaaaa-2", "Libraries updated: 1.", True),
    (SAME, 1, "b==1", "", "old", "newest already", False),
    (SAME, 0, "b==2", "", "old", "not updated", False),
    (SAME, 1, "b==2", f"{SAME} b==2", "old", "did not start", False),
    (SAME, 1, "b==3", f"{SAME} b==2", "1-aaaaaaaaaaaa-2", "updated: 1.", True),  # newer ones: tried
    (OTHER, 1, "b==2", "", "1-aaaaaaaaaaaa-2", "updated: 1.", True),
    (OTHER, 1, "b==1", "", "1-aaaaaaaaaaaa-2", "newest already", True),
    (OTHER, 0, "b==2", "", "listed", "do not fit", False),
    (OTHER, 1, "b==2", f"{SAME} b==2", "listed", "did not start", False),
    (OTHER, 1, "b==2", f"{OTHER} b==2", "1-aaaaaaaaaaaa-2", "updated: 1.", True)])
def test_an_update_takes_new_libraries_or_keeps_what_works(tmp_path, old, fits, new, held, rel, note, marked):
    if held:
        sha, lib = held.split()
        libs = hashlib.sha256(f"a==1\n{lib}\n".encode()).hexdigest()[:16]
        (tmp_path / "libs-held").write_text(f"{sha} {libs}\n")
    r = subprocess.run(["bash", "-euo", "pipefail", "-c", FAKE], capture_output=True, text=True, timeout=20, check=False,
                       env={"PATH": "/usr/bin:/bin", "T": str(tmp_path), "ROOT": str(ROOT), "OLD": old, "FITS": str(fits), "NEW": new})
    assert r.returncode == 0, r.stderr
    assert re.search(rf"^REL {rel}", r.stdout, re.M) and note in r.stdout and ("\nTRY" in r.stdout) is marked, r.stdout
    left = {p.name for p in (tmp_path / "releases").iterdir()}
    assert left == {"old"} | ({re.search(r"^REL (.*)$", r.stdout, re.M)[1]} - {"listed"})  # nothing half-made stays
