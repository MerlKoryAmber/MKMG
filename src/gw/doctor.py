"""Secret files check (stage 8, ADR-0016 п. 4): owner, group and mode of every key and secret on disk."""

from __future__ import annotations

import grp
import os
import pwd
import stat
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Rule:
    pattern: str  # a path or a folder/*glob
    owner: str
    group: str
    max_mode: int  # no permission bit beyond these


RULES = (
    Rule("/etc/mkmg/mkmg.env", "root", "mkmg", 0o640),
    Rule("/etc/mkmg/mail.key", "root", "mkmg", 0o640),
    Rule("/etc/mkmg/ad.secret", "root", "mkmg", 0o640),
    Rule("/etc/mkmg/mfa.secret", "root", "mkmg", 0o640),
    Rule("/etc/mkmg/tls/*.key", "root", "root", 0o600),
    Rule("/etc/mkmg/dkim/*.key", "root", "mkmg", 0o640),
    Rule("/var/lib/mkmg/tls/*.key", "mkmg", "mkmg", 0o600),
    Rule("/var/lib/mkmg/tls-upload/*.key", "mkmg", "mkmg", 0o600),
    Rule("/root/mkmg-console-admin.txt", "root", "root", 0o600),
)
DIRS = (
    Rule("/etc/mkmg", "root", "mkmg", 0o750),
    Rule("/etc/mkmg/dkim", "root", "mkmg", 0o750),
    Rule("/etc/mkmg/tls", "root", "root", 0o700),
    Rule("/var/lib/mkmg", "mkmg", "mkmg", 0o700),
    Rule("/var/lib/mkmg/quarantine", "mkmg", "mkmg", 0o700),
)


def _paths(pattern: str) -> list[Path]:
    if "*" in pattern:
        folder, glob = pattern.rsplit("/", 1)
        return sorted(Path(folder).glob(glob)) if Path(folder).is_dir() else []
    p = Path(pattern)
    return [p] if p.exists() else []


def check(rules=RULES, dirs=DIRS) -> list[str]:
    """Problems as text, empty when everything is as it should be. Missing optional files are fine."""
    problems = []
    for rule in (*rules, *dirs):
        for p in _paths(rule.pattern):
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                problems.append(f"{p}: is a symlink")
                continue
            owner, group = pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name
            mode = stat.S_IMODE(st.st_mode)
            if (owner, group) != (rule.owner, rule.group):
                problems.append(f"{p}: owner {owner}:{group}, expected {rule.owner}:{rule.group}")
            if mode & ~rule.max_mode:
                problems.append(f"{p}: mode {mode:o}, at most {rule.max_mode:o}")
    return problems
