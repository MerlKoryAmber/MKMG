#!/usr/bin/env python3
"""Sections of verify.sh: the list of them, or a script with the chosen ones only.

A section starts with ``echo "== NAME"`` or ``#== NAME`` at the beginning of a line. What stands before the
first one (settings kept for the restore, functions, the test accounts) and everything from the cleanup on is
always there. ``#needs: WORDS`` right under the start names a section that has to run before it.
"""

from __future__ import annotations

import sys
from pathlib import Path

LAST = "cleanup"
WHOLE = "count: "  # sums over the whole run


def split(text: str) -> tuple[str, list[tuple[str, str]], str]:
    """(the beginning, [(name, lines)], from the cleanup to the end)."""
    parts: list[tuple[str, list[str]]] = [("", [])]
    for line in text.splitlines(keepends=True):
        name = ""
        if line.startswith('echo "== '):
            name = line[9:].rstrip().removesuffix('"').replace('\\"', '"')
        elif line.startswith("#== "):
            name = line[4:].strip()
        if name:
            parts.append((name, []))
        parts[-1][1].append(line)
    names = [n for n, _ in parts]
    end = names.index(LAST)
    done = [(n, "".join(x)) for n, x in parts]
    return done[0][1], done[1:end], "".join(x for _n, x in done[end:])


def needs(body: str) -> list[str]:
    return [x[7:].strip() for x in body.splitlines()[:3] if x.startswith("#needs:")]


def choose(sections: list[tuple[str, str]], words: list[str]) -> list[int]:
    """Numbers of the sections whose names hold one of the words, with those they need."""
    todo, out = list(words), set()
    while todo:
        word = todo.pop()
        found = [i for i, (name, _b) in enumerate(sections)
                 if word.lower() in name.lower() and not name.startswith(WHOLE)]
        if not found:
            raise SystemExit(f"no such section: {word} (verify.sh --list)")
        for i in found:
            if i not in out:
                out.add(i)
                todo += needs(sections[i][1])
    return sorted(out)


def main(argv: list[str]) -> int:
    head, sections, tail = split(Path(argv[0]).read_text(encoding="utf-8"))
    if argv[1] == "--list":
        print(*(n for n, _b in sections if not n.startswith(WHOLE)), sep="\n")
        return 0
    words = [w.strip() for w in argv[2].split(",") if w.strip()]
    if not words:
        raise SystemExit("--only: words from the names of the sections, by commas")
    chosen = choose(sections, words)
    Path(argv[3]).write_text(head + "".join(sections[i][1] for i in chosen) + tail, encoding="utf-8")
    print(f"part of the gate: {len(chosen)} of {len(sections)} sections")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
