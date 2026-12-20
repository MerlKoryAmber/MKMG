"""Daily backup (stage 8, ADR-0016 п. 5): database dump, gateway data and keys, checked before old ones go.

Runs as root (``mkmg backup run``, timer ``mkmg-backup.timer``). The dump is taken as the service user
(peer authentication). Nothing is restored automatically: README describes the steps.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

NAME = re.compile(r"^mkmg-\d{8}-\d{6}$")
SOURCES = {"data.tar.gz": "/var/lib/mkmg", "etc.tar.gz": "/etc/mkmg"}
SKIP_DIRS = ("metrics",)  # regenerated every minute


@dataclass
class Result:
    path: Path
    files: dict[str, dict] = field(default_factory=dict)
    removed: list[str] = field(default_factory=list)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _tar(src: str, dest: Path) -> int:
    count = 0

    def keep(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        nonlocal count
        parts = Path(info.name).parts
        if len(parts) > 1 and parts[1] in SKIP_DIRS:
            return None
        count += info.isfile()
        return info

    if not os.path.isdir(src):  # an empty archive would pass the check and let prune drop good backups
        raise RuntimeError(f"{src}: folder missing, backup not written")
    with tarfile.open(dest, "w:gz", compresslevel=6) as tar:
        tar.add(src, arcname=os.path.basename(src), filter=keep)
    return count


def dump(dest: Path, run: Callable = subprocess.run, user: str = "mkmg") -> None:
    with open(dest, "wb") as fh:
        done = run(
            ["runuser", "-u", user, "--", "pg_dump", "-Fc", "-d", "mkmg"],
            stdout=fh,
            stderr=subprocess.PIPE,
            cwd="/",
            check=False,
            timeout=3600,
        )
    if done.returncode != 0:
        raise RuntimeError(
            f"pg_dump exit {done.returncode}: {(done.stderr or b'').decode(errors='replace')[:300]}"
        )


def check(path: Path, run: Callable = subprocess.run) -> None:
    """The backup is readable: the dump lists, the archives open, every sha256 matches the manifest."""
    manifest = json.loads((path / "MANIFEST.json").read_text(encoding="utf-8"))
    for name, meta in manifest["files"].items():
        if _sha256(path / name) != meta["sha256"]:
            raise RuntimeError(f"{name}: sha256 differs from the manifest")
    listed = run(
        ["pg_restore", "--list", str(path / "db.dump")], capture_output=True, check=False, timeout=600
    )
    if listed.returncode != 0 or b"TABLE DATA" not in listed.stdout:
        raise RuntimeError("db.dump: pg_restore --list failed or found no table data")
    for name, meta in manifest["files"].items():
        if not name.endswith(".tar.gz"):
            continue
        with tarfile.open(path / name, "r:gz") as tar:
            n = sum(1 for m in tar.getmembers() if m.isfile())
        if n != meta["entries"]:
            raise RuntimeError(f"{name}: {n} files, the manifest says {meta['entries']}")


def prune(root: Path, keep_days: int, now: datetime, keep: Path) -> list[str]:
    cutoff = now - timedelta(days=keep_days)
    removed = []
    for d in sorted(root.iterdir()):
        if d == keep or not d.is_dir() or d.is_symlink() or not NAME.match(d.name):
            continue
        stamp = datetime.strptime(d.name[5:], "%Y%m%d-%H%M%S").replace(tzinfo=UTC)
        if stamp < cutoff:
            shutil.rmtree(d)
            removed.append(d.name)
    return removed


def run_backup(
    root: Path,
    keep_days: int,
    run: Callable = subprocess.run,
    now: datetime | None = None,
    sources: dict[str, str] | None = None,
) -> Result:
    now = now or datetime.now(UTC)
    os.umask(0o077)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    path = root / f"mkmg-{now:%Y%m%d-%H%M%S}"
    tmp = root / f".{path.name}.partial"
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(mode=0o700)
    res = Result(path)
    try:
        dump(tmp / "db.dump", run)
        res.files["db.dump"] = {}
        for name, src in (sources or SOURCES).items():
            res.files[name] = {"source": src, "entries": _tar(src, tmp / name)}
        for name, meta in res.files.items():
            meta["sha256"] = _sha256(tmp / name)
            meta["bytes"] = (tmp / name).stat().st_size
        (tmp / "MANIFEST.json").write_text(
            json.dumps({"created_at": now.isoformat(timespec="seconds"), "files": res.files}, indent=1),
            encoding="utf-8",
        )
        check(tmp, run)
        tmp.rename(path)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    res.removed = prune(root, keep_days, now, path)  # only after the new one is written and checked
    return res
