"""Rule sets of SpamAssassin: the stock rules and KAM (ADR-0022). Root side: update, go back, rule list.

Everything lives under ``/var/lib/spamassassin/mkmg`` (root only writes, everybody reads):

* ``kam/current`` — the KAM channel in use; ``kam/rules`` — what mkmg-spamd-kam loads: links to the stock
  rules in use and to ``kam/current``; ``stock/previous``, ``kam/previous`` — one version back;
* ``state.json`` — versions and dates; ``index.json`` — every rule with its stock and KAM score (console).

An update is downloaded into a copy (sa-update checks the signature), tried with ``spamassassin --lint`` and
only then swapped in; the services are restarted and asked about a sample message, and if one does not
answer the previous version comes back. A version somebody went back from is not installed again by itself.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BASE = Path("/var/lib/spamassassin")
SITE = Path("/etc/mail/spamassassin")
DUMP = Path(__file__).with_name("sa_dump.pl")
KAM_KEY = Path(__file__).with_name("kam_channel.asc")
KAM_FINGERPRINT = "21D97142272C9066FCAA792B4A156DA524C063D8"
CHANNELS = {"stock": "updates.spamassassin.org", "kam": "kam.sa-channels.mcgrail.com"}
TIMEOUT = 600  # seconds for one external command
SAMPLE = (b"From: claude-probe <probe@example.org>\r\nTo: <probe@example.local>\r\nSubject: probe\r\n"
          b"Date: Tue, 22 Dec 2026 12:00:00 +0300\r\nMessage-ID: <probe@example.org>\r\n\r\nprobe\r\n")


class RulesError(RuntimeError):
    pass


def folder(channel: str) -> str:
    """Name sa-update gives to a channel: updates_spamassassin_org (and the same + .cf)."""
    return CHANNELS[channel].replace(".", "_")


def version_of(place: Path, channel: str) -> str | None:
    try:
        with open(place / f"{folder(channel)}.cf", encoding="utf-8", errors="replace") as fh:
            m = re.search(r"UPDATE version (\d+)", fh.read(2000))
    except OSError:
        return None
    return m.group(1) if m else None


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _write(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.new")
    tmp.write_text(text, encoding="utf-8")
    tmp.chmod(0o644)
    tmp.replace(path)


@dataclass
class Store:
    """The folders; replaceable in tests."""

    base: Path = BASE
    site: Path = SITE
    run: Callable[..., Any] = subprocess.run

    @property
    def root(self) -> Path:
        return self.base / "mkmg"

    @property
    def kam_rules(self) -> Path:
        return self.root / "kam" / "rules"

    @property
    def kam_site(self) -> Path:
        return self.site / "mkmg-kam"

    def live(self) -> Path:
        """Where the stock rules of the installed SpamAssassin are: <base>/4.000001."""
        out = self._run(["spamassassin", "--version"]).stdout
        m = re.search(r"version (\d+)\.(\d+)\.(\d+)", out)
        if not m:
            raise RulesError(f"unexpected answer of spamassassin --version: {out[:100]!r}")
        return self.base / f"{int(m[1])}.{int(m[2]):03d}{int(m[3]):03d}"

    def current(self, channel: str) -> Path:
        return self.live() if channel == "stock" else self.root / "kam" / "current"

    def previous(self, channel: str) -> Path:
        return self.root / channel / "previous"

    def _run(self, cmd: list[str]) -> Any:
        try:
            return self.run(cmd, capture_output=True, text=True, check=False, timeout=TIMEOUT, cwd="/")
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RulesError(f"{cmd[0]}: {exc}") from exc

    # --- state -----------------------------------------------------------------------------------------
    def state(self) -> dict[str, dict[str, Any]]:
        return read_state(self.root)

    def note(self, channel: str, **changes: Any) -> None:
        st = self.state()
        st[channel] = {**st.get(channel, {}), **changes}
        self.root.mkdir(parents=True, exist_ok=True)
        _write(self.root / "state.json", json.dumps(st, indent=1))

    # --- pieces ----------------------------------------------------------------------------------------
    def _swap(self, channel: str, incoming: Path, keep: Path) -> None:
        """``incoming`` becomes the version in use, the one in use goes to ``keep``; put back on an error."""
        cur, names = self.current(channel), (folder(channel), f"{folder(channel)}.cf")
        cur.mkdir(parents=True, exist_ok=True)
        keep.mkdir(parents=True, exist_ok=True)
        done: list[tuple[Path, Path]] = []
        try:
            for name in names:
                for src, dst in ((cur / name, keep / name), (incoming / name, cur / name)):
                    if src.exists():
                        os.rename(src, dst)
                        done.append((src, dst))
        except OSError as exc:
            for src, dst in reversed(done):
                os.rename(dst, src)
            raise RulesError(f"cannot replace the rules: {exc}") from exc

    def link_kam(self, place: Path | None = None, kam: Path | None = None) -> Path:
        """The folder with the stock rules in use and one KAM version side by side."""
        place = place or self.kam_rules
        place.mkdir(parents=True, exist_ok=True)
        for old in place.iterdir():
            old.unlink()
        for channel, src in (("stock", self.live()), ("kam", kam or self.current("kam"))):
            for name in (folder(channel), f"{folder(channel)}.cf"):
                if not (src / name).exists():
                    raise RulesError(f"no {channel} rules in {src}")
                (place / name).symlink_to(src / name)
        return place

    def prepare_site(self, place: Path | None = None, ours: bool = True) -> Path:
        """Site folder of the KAM instance: the plugins of the main one and, with ``ours``, its settings."""
        place = place or self.kam_site
        place.mkdir(parents=True, exist_ok=True)
        want = {p.name: p for p in self.site.glob("*.pre")}
        if ours:
            want |= {p.name: p for p in self.site.glob("*.cf")}  # the same settings, or the difference lies
        for old in place.iterdir():
            if old.is_symlink():
                old.unlink()
        for name, src in want.items():
            (place / name).symlink_to(src)
        return place

    def lint(self, rules: Path, site: Path) -> None:
        done = self._run(["spamassassin", "-C", str(rules), f"--siteconfigpath={site}", "--lint"])
        if done.returncode != 0:
            raise RulesError("the rules do not pass spamassassin --lint: "
                             + (done.stderr or done.stdout)[-600:])

    def _dump(self, rules: Path, site: Path) -> dict[str, tuple[float, str]]:
        done = self._run(["perl", str(DUMP), str(rules), str(site)])
        out = {}
        for line in done.stdout.splitlines():
            name, _, rest = line.partition("\t")
            score, _, text = rest.partition("\t")
            with contextlib.suppress(ValueError):
                out[name] = (float(score), text)
        if done.returncode != 0 or not out:
            raise RulesError(f"cannot list the rules: {done.stderr[-300:]}")
        return out

    def build_index(self) -> int:
        """Every KAM rule and every stock rule whose score KAM changes, as SpamAssassin itself sees them."""
        with tempfile.TemporaryDirectory(prefix="mkmg-sa-") as tmp:
            bare = self.prepare_site(Path(tmp) / "site", ours=False)
            stock, kam = self._dump(self.live(), bare), self._dump(self.link_kam(), bare)
        rules = [{"name": n, "score": s, "stock": stock[n][0] if n in stock else None,
                  "text": text or (stock[n][1] if n in stock else "")}
                 for n, (s, text) in kam.items() if n not in stock or stock[n][0] != s]
        _write(self.root / "index.json", json.dumps({"built_at": _now(), "rules": rules}, ensure_ascii=False))
        return len(rules)

    def _download(self, channel: str, stage: Path) -> bool:
        """True: a newer version is in ``stage`` (signature checked by sa-update); False: nothing newer."""
        shutil.rmtree(stage, ignore_errors=True)
        stage.mkdir(parents=True)
        cur = self.current(channel)
        for name in (folder(channel), f"{folder(channel)}.cf"):  # sa-update reads the present version here
            if (cur / name).is_dir():
                shutil.copytree(cur / name, stage / name)
            elif (cur / name).exists():
                shutil.copy2(cur / name, stage / name)
        cmd = ["sa-update", "-v", "--updatedir", str(stage), "--channel", CHANNELS[channel]]
        if channel == "kam":
            keys = self.root / "keys"
            keys.mkdir(mode=0o700, exist_ok=True)
            got = self._run(["sa-update", "--gpghomedir", str(keys), "--import", str(KAM_KEY)])
            if got.returncode != 0:
                raise RulesError(f"the key of the KAM channel is not imported: {got.stderr[-300:]}")
            cmd += ["--gpghomedir", str(keys), "--gpgkey", KAM_FINGERPRINT]
        done = self._run(cmd)
        if done.returncode not in (0, 1):
            raise RulesError(f"sa-update ended with code {done.returncode}: "
                             + (done.stderr + done.stdout)[-600:])
        return done.returncode == 0

    # --- what the console and the timer ask for --------------------------------------------------------
    def update(self, channel: str, activate: Callable[[], None], by_hand: bool = False) -> str:
        """Install the newest version. ``activate`` applies the configuration, restarts and probes."""
        stage = self.root / channel / "stage"
        try:
            newer = self._download(channel, stage)
            version = version_of(stage, channel)
            before = version_of(self.current(channel), channel)
            if not newer or version == before:
                self.note(channel, checked_at=_now(), error=None, version=before)
                return f"{channel}: {before} is the newest version"
            if version == self.state().get(channel, {}).get("held") and not by_hand:
                self.note(channel, checked_at=_now(), error=None)
                return f"{channel}: {version} is held back after going back from it"
            self._try(channel, stage)
            self._put(channel, stage, version, before, activate)
            return f"{channel}: {before or 'none'} -> {version}"
        except (RulesError, OSError) as exc:
            self.note(channel, checked_at=_now(), error=str(exc)[:600])
            raise RulesError(str(exc)) from exc
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    def _try(self, channel: str, stage: Path) -> None:
        if channel == "stock":
            self.lint(stage, self.site)
            return
        with tempfile.TemporaryDirectory(prefix="mkmg-sa-") as tmp:
            self.lint(self.link_kam(Path(tmp) / "rules", stage), self.prepare_site(Path(tmp) / "site"))

    def _put(self, channel: str, incoming: Path, version: str | None, before: str | None,
             activate: Callable[[], None], held: str | None = None) -> None:
        keep = self.root / channel / "keep"
        shutil.rmtree(keep, ignore_errors=True)
        self._swap(channel, incoming, keep)
        try:
            self._refresh(channel)
            activate()
        except (RulesError, OSError) as exc:
            if before is None:
                shutil.rmtree(self.current(channel), ignore_errors=True)
                raise RulesError(f"{version} does not work: {exc}") from exc
            self._swap(channel, keep, incoming)
            self.note(channel, held=version)  # before the restart: even if that fails, not tried every night
            self._refresh(channel)
            activate()
            raise RulesError(f"{version} does not work, {before} is back: {exc}") from exc
        prev = self.previous(channel)
        shutil.rmtree(prev, ignore_errors=True)
        if before is not None:
            prev.parent.mkdir(parents=True, exist_ok=True)
            os.rename(keep, prev)
        shutil.rmtree(keep, ignore_errors=True)
        self.note(channel, version=version, previous=before, installed_at=_now(), checked_at=_now(),
                  held=held, error=None)

    def _refresh(self, channel: str) -> None:
        """After any change of the files: the KAM folder and the rule list follow."""
        if version_of(self.root / "kam" / "current", "kam") is None:
            return
        self.link_kam()
        self.build_index()

    def go_back(self, channel: str, activate: Callable[[], None]) -> str:
        """Swap the version in use and the previous one; the newer of the two is then held back."""
        prev = self.previous(channel)
        target, before = version_of(prev, channel), version_of(self.current(channel), channel)
        if target is None or before is None:
            raise RulesError(f"{channel}: there is no previous version")
        incoming = self.root / channel / "stage"
        shutil.rmtree(incoming, ignore_errors=True)
        shutil.copytree(prev, incoming)
        try:
            self._put(channel, incoming, target, before, activate,
                      held=before if int(before) > int(target) else None)
        finally:
            shutil.rmtree(incoming, ignore_errors=True)
        return f"{channel}: {before} -> {target}"


# --- read side (console, filter configuration): no root needed ------------------------------------------
def read_state(root: Path = BASE / "mkmg") -> dict[str, dict[str, Any]]:
    try:
        got = json.loads((root / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return got if isinstance(got, dict) else {}


def read_index(root: Path = BASE / "mkmg") -> list[dict[str, Any]]:
    try:
        return json.loads((root / "index.json").read_text(encoding="utf-8"))["rules"]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def is_dmarc(name: str) -> bool:
    return "DMARC" in name


def render_scores(index: list[dict[str, Any]], own: dict[str, float]) -> str:
    """Site file of the KAM instance: DMARC rules as without KAM (ADR-0021 decides on DMARC), own scores."""
    lines = ["# Generated by `mkmg checks apply` (kam.scores). Do not edit: changes are overwritten."]
    lines += [f"score {r['name']} {float(r['stock'] or 0):g}" for r in index
              if is_dmarc(r["name"]) and r["name"] not in own]
    lines += [f"score {n} {v:g}" for n, v in sorted(own.items())]
    return "\n".join(lines) + "\n"
