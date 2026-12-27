"""Unit tests in several processes: all of them, or those that a change touches (CLAUDE.md §4).

    python tools/run_tests.py              everything
    python tools/run_tests.py --changed    tests for what differs from main, committed or not
    python tools/run_tests.py --changed --show   only say which

A test file is touched when it is changed itself or names the changed module. Common ground (the path of a
message, the database, rights, the root queue, settings, the installer) and what no test names run everything.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKERS = 2
NOTHING = ("docs/", "README.md", "CHANGELOG.md", "PLAN.md", "CLAUDE.md", ".cursor/", ".claude/", ".gitignore",
           ".graphifyignore")
COMMON = re.compile(
    r"src/gw/(db|settings|locks|mail|rules|migrations)/|src/gw/(rootreq|config|i18n|mfa|cli|cli_mail|cli_console)\.py"
    r"|src/gw/web/(core|auth|app|labels)\.py|src/gw/web/templates/(base|macros)\.html"
    r"|scripts/(?!verify)|deploy/|pyproject\.toml|tests/(?!test_)")
PAGES = {"tests/test_i18n.py", "tests/test_ui_display.py"}  # what every page has to keep to


def _tests() -> dict[str, str]:
    return {p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8")
            for p in (ROOT / "tests").glob("test_*.py")}


def _named(path: str, tests: dict[str, str]) -> set[str]:
    """Tests that name a module: ``gw.web.pages_x``, ``from gw.web import pages_x``, or a file by its name."""
    p = Path(path)
    if p.suffix != ".py" or not path.startswith("src/"):
        return {t for t, text in tests.items() if p.name in text}
    parts = list(p.with_suffix("").parts[1:])
    if parts[-1] == "__init__":
        parts.pop()
    package, name = r"\.".join(parts[:-1]), parts[-1]
    use = re.compile(rf"\b{package}\.{name}\b|from {package} import (?:\([^)]*|[^\n]*)\b{name}\b")
    return {t for t, text in tests.items() if use.search(text)}


def _behind(path: str) -> list[str]:
    """The modules that show a template."""
    name = Path(path).name
    return [p.relative_to(ROOT).as_posix() for p in (ROOT / "src/gw/web").glob("*.py")
            if f'"{name}"' in p.read_text(encoding="utf-8")]


def pick(changed: list[str]) -> tuple[set[str], str]:
    """(test files, why everything has to run or "")."""
    tests, out = _tests(), set()
    for path in changed:
        if path.startswith("docs/guide/"):  # shown in the console
            out.add("tests/test_guide.py")
            continue
        if path.startswith(NOTHING):
            continue
        if COMMON.search(path):
            return set(), f"common ground: {path}"
        if path in tests:
            out.add(path)
            continue
        if path.startswith("tests/") and not (ROOT / path).exists():
            continue  # a test that is gone
        page = path.startswith("src/gw/web/")
        found = _named(path, tests)
        if path.startswith("tools/") and not found:
            continue  # a tool of the developer: nothing of the gateway depends on it
        if path.endswith(".html"):
            for module in _behind(path):
                found |= _named(module, tests) | _page_tests(module, tests)
        elif page and path.endswith(".py"):
            found |= _page_tests(path, tests)
        if page:
            found |= PAGES
        if not found - PAGES and not path.endswith((".po", ".css", ".js")):
            return set(), f"no test names {path}"
        out |= found
    return out, ""


def _page_tests(module: str, tests: dict[str, str]) -> set[str]:
    """Tests that open the addresses of a page."""
    text = (ROOT / module).read_text(encoding="utf-8") if (ROOT / module).exists() else ""
    urls = {u.split("{")[0].rstrip("/") for u in re.findall(r'(?:router\.\w+\(|PATH = )"(/[^"]+)"', text)}
    uses = [re.compile(re.escape(u) + r'[/?"\'{]') for u in urls if len(u) > 2]
    return {t for t, body in tests.items() if any(u.search(body) for u in uses)}


def changes() -> list[str]:
    def git(*args: str) -> list[str]:
        done = subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=ROOT, capture_output=True,
                              text=True, encoding="utf-8", check=True)
        return done.stdout.splitlines()

    base = git("merge-base", "HEAD", "main")[0]
    new = git("ls-files", "--others", "--exclude-standard")
    return sorted({*git("diff", "--name-only", "--no-renames", base), *new})


def run(files: list[str], workers: int) -> int:
    """Tests one by one to each process in turn; every collected test must be accounted for."""
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONUTF8": "1"}
    base = [sys.executable, "-m", "pytest", "-q", "-p", "no:warnings", "-p", "no:cacheprovider"]
    kw = {"cwd": ROOT, "env": env, "text": True, "encoding": "utf-8", "errors": "replace"}
    col = subprocess.run([*base, "--collect-only", *files], capture_output=True, **kw)
    ids = [x for x in col.stdout.splitlines() if "::" in x]
    if col.returncode or not ids:
        print(col.stdout[-3000:], col.stderr[-1000:])
        return 1
    total: dict[str, int] = {}
    failed = 0
    with tempfile.TemporaryDirectory(prefix="mkmg-tests-") as tmp:
        procs = []
        for i in range(min(workers, len(ids))):
            mine = Path(tmp) / f"{i}.txt"
            mine.write_text("\n".join(ids[i::workers]), encoding="utf-8")
            log = open(Path(tmp) / f"{i}.log", "w+", encoding="utf-8", errors="replace")  # noqa: SIM115
            procs.append((log, subprocess.Popen([*base, "--tb=short", "-rfE", f"@{mine}"], stdout=log,
                                                stderr=subprocess.STDOUT, **kw)))
        for log, proc in procs:
            code = proc.wait()
            log.seek(0)
            out = log.read()
            log.close()
            failed += code != 0
            if code:
                print(out[-8000:])
            last = out.strip().splitlines()[-1] if out.strip() else ""
            for num, word in re.findall(r"(\d+) (passed|failed|skipped|xfailed|error)", last):
                total[word] = total.get(word, 0) + int(num)
    whole = sum(total.values()) == len(ids)
    print(f"tests: {len(ids)}, " + ", ".join(f"{k} {v}" for k, v in total.items())
          + ("" if whole else " — NOT ALL OF THEM RAN"))
    return 0 if whole and not failed else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--changed", action="store_true")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--workers", type=int, default=WORKERS)
    args = ap.parse_args()
    files, why = pick(changes()) if args.changed else (set(), "asked for")
    if why:
        print(f"all tests ({why})")
    elif not files:
        print("no code changed: nothing to run")
        return 0
    else:
        print("tests of the change:", *sorted(files), sep="\n  ")
    return 0 if args.show else run(sorted(files) or ["tests"], args.workers)


if __name__ == "__main__":
    sys.exit(main())
