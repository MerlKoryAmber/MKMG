"""Rule sets of SpamAssassin: the stock rules and KAM (ADR-0022). Root side: update, go back, rule list.

Everything lives under ``/var/lib/spamassassin/mkmg`` (root only writes, everybody reads):

* ``kam/current`` — the KAM channel in use; ``kam/rules`` — what mkmg-spamd-kam loads: links to the stock
  rules in use and to ``kam/current``; ``stock/previous``, ``kam/previous`` — one version back;
* ``state.json`` — versions and dates; ``index.json`` — every rule with its stock and KAM score (console).

An update is downloaded into a copy (sa-update checks the signature), tried with ``spamassassin --lint`` and
only then swapped in; the services are restarted and asked about a sample message, and if one does not
answer the previous version comes back. A version somebody went back from is not installed again by itself.

Until a version has proved itself the one before it waits in ``<channel>/keep`` and ``state.json`` says
``pending``: whatever stops the process in between (kill, reboot), ``recover`` puts the old version back.
The services follow the files by a signature of what they were started with (``running`` in ``state.json``).
"""

from __future__ import annotations

import contextlib
import hashlib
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

from gw.settings.validators import items

BASE = Path("/var/lib/spamassassin")
SITE = Path("/etc/mail/spamassassin")
DUMP = Path(__file__).with_name("sa_dump.pl")
KAM_KEY = Path(__file__).with_name("kam_channel.asc")
KAM_FINGERPRINT = "21D97142272C9066FCAA792B4A156DA524C063D8"
CHANNELS = {"stock": "updates.spamassassin.org", "kam": "kam.sa-channels.mcgrail.com"}
TIMEOUT = 180  # seconds for one external command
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


def _dir(path: Path) -> Path:
    """A folder the service user can read whatever the umask of the caller is."""
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o755)
    return path


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def _write(path: Path, text: str) -> None:
    """Whole or not at all, also after a power failure."""
    tmp = path.with_name(f".{path.name}.new")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    tmp.chmod(0o644)
    tmp.replace(path)
    _sync()


def _sync() -> None:
    if hasattr(os, "sync"):  # POSIX
        os.sync()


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

    def keep(self, channel: str) -> Path:
        return self.root / channel / "keep"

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
        _dir(self.root)
        _write(self.root / "state.json", json.dumps(st, indent=1))

    # --- pieces ----------------------------------------------------------------------------------------
    def _swap(self, channel: str, incoming: Path) -> None:
        """``incoming`` becomes the version in use, the one in use goes to ``keep``."""
        cur, keep = _dir(self.current(channel)), _dir(self.keep(channel))
        for name in (folder(channel), f"{folder(channel)}.cf"):
            if (cur / name).exists():
                os.rename(cur / name, keep / name)
            os.rename(incoming / name, cur / name)
        _sync()

    def _restore(self, channel: str, before: str | None) -> None:
        """Undo ``_swap``, complete or not; may be repeated after being interrupted itself."""
        cur, keep = self.current(channel), self.keep(channel)
        for name in (folder(channel), f"{folder(channel)}.cf"):
            if before is None:
                _remove(cur / name)
            elif (keep / name).exists():  # otherwise the old one has not left its place
                _remove(cur / name)
                os.rename(keep / name, cur / name)
        shutil.rmtree(keep, ignore_errors=True)

    def _settle(self, channel: str) -> None:
        """The new version works: the kept one becomes the previous version."""
        keep, prev = self.keep(channel), self.previous(channel)
        if version_of(keep, channel) is None:
            shutil.rmtree(keep, ignore_errors=True)
            return
        shutil.rmtree(prev, ignore_errors=True)
        os.rename(keep, prev)

    def _no_pending(self, channel: str) -> None:
        if self.state().get(channel, {}).get("pending"):  # its only good copy is in ``keep``: do not touch it
            raise RulesError(f"{channel}: an interrupted change is not undone yet")

    def unfinished(self) -> bool:
        st = self.state()
        return any(st.get(ch, {}).get("pending") or self.keep(ch).exists() for ch in CHANNELS)

    def recover(self, channel: str) -> str | None:
        """Undo in the files what a killed process left behind; call it before any other change of the rules.
        The services then follow by their signature."""
        shutil.rmtree(self.root / channel / "stage", ignore_errors=True)
        st, keep = self.state().get(channel, {}), self.keep(channel)
        pending, kept = st.get("pending"), version_of(keep, channel)
        if not pending:
            if not keep.exists() or not any(keep.iterdir()):
                shutil.rmtree(keep, ignore_errors=True)
                return None
            now = version_of(self.current(channel), channel)
            if kept and (kept, now) == (st.get("previous"), st.get("version")):
                self._settle(channel)  # the change was confirmed, only the old copy had not moved yet
                return None
            pending = {"version": None, "before": kept or "the version before"}  # state.json was lost
        before = pending["before"]
        self._restore(channel, before)
        text = (f"the change to {pending['version'] or 'a new version'} was interrupted, "
                f"{before or 'nothing'} is back")
        self.note(channel, pending=None, error=text, version=version_of(self.current(channel), channel))
        self._refresh(channel)
        return f"{channel}: {text}"

    def link_kam(self, place: Path | None = None, kam: Path | None = None) -> Path:
        """The folder with the stock rules in use and one KAM version side by side."""
        place = place or self.kam_rules
        _dir(place)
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
        _dir(place)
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

    def _versions(self) -> list[str | None]:
        return [version_of(self.current(ch), ch) for ch in CHANNELS]

    def follow_index(self) -> None:
        """The rule list matches the files in place, also after an interruption or a gateway update."""
        if _index(self.root).get("of") != self._versions():
            self._refresh("stock")

    def build_index(self) -> int:
        """Every KAM rule and every stock rule whose score KAM changes, as SpamAssassin itself sees them."""
        with tempfile.TemporaryDirectory(prefix="mkmg-sa-") as tmp:
            bare = self.prepare_site(Path(tmp) / "site", ours=False)
            stock, kam = self._dump(self.live(), bare), self._dump(self.link_kam(), bare)
        plain = {n: s for n, (s, _text) in stock.items() if s}
        rules = [{"name": n, "score": s, "stock": stock[n][0] if n in stock else None,
                  "text": text or (stock[n][1] if n in stock else "")}
                 for n, (s, text) in kam.items() if n not in stock or stock[n][0] != s]
        _write(self.root / "index.json", json.dumps({"built_at": _now(), "rules": rules, "stock": plain,
                                                     "of": self._versions()},
                                                    ensure_ascii=False))
        return len(rules)

    def _download(self, channel: str, stage: Path) -> bool:
        """True: a newer version is in ``stage`` (signature checked by sa-update); False: nothing newer."""
        shutil.rmtree(stage, ignore_errors=True)
        _dir(stage.parent)
        _dir(stage)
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
            self._no_pending(channel)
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
        except Exception as exc:  # whatever it is, the console must show it
            with contextlib.suppress(OSError):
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
             activate: Callable[[], None], held: str | None = None, blame: bool = True) -> None:
        """``blame``: a version that does not work is not installed by itself again."""
        shutil.rmtree(self.keep(channel), ignore_errors=True)
        self.note("kam", running=None)  # it reads the stock rules too
        self.note(channel, pending={"version": version, "before": before}, running=None)
        try:
            self._swap(channel, incoming)
            self._refresh(channel)
            activate()
        except Exception as exc:  # any failure at all: unproved rules never stay in use
            self._restore(channel, before)
            self.note(channel, pending=None, **({"held": version} if blame and before else {}))
            if before is None:
                raise RulesError(f"{version} does not work: {exc}") from exc
            try:
                self._refresh(channel)
                activate()
            except Exception as again:
                raise RulesError(f"{version} does not work: {exc}; the files of {before} are back, but: "
                                 f"{again}") from again
            raise RulesError(f"{version} does not work, {before} is back: {exc}") from exc
        self.note(channel, version=version, previous=before, installed_at=_now(), checked_at=_now(),
                  held=held, error=None, pending=None)
        self._settle(channel)

    def _refresh(self, channel: str) -> None:
        """After any change of the files: the KAM folder and the rule list follow."""
        if version_of(self.root / "kam" / "current", "kam") is None:
            return
        try:
            self.link_kam()
            self.build_index()
        except (RulesError, OSError) as exc:
            if channel == "kam":
                raise
            self.note("kam", error=str(exc)[:600])  # trouble with KAM does not stop the stock rules

    def signature(self, channel: str, unit: Path | None = None) -> str:
        """Changes when the service of the channel has to read its files again."""
        h = hashlib.sha256()
        for ch in CHANNELS if channel == "kam" else ("stock",):
            h.update(f"{self.current(ch)} {version_of(self.current(ch), ch)}\n".encode())
        site = self.kam_site if channel == "kam" else self.site
        files = [p for p in site.iterdir() if p.suffix in (".cf", ".pre") and p.is_file()]
        for p in sorted(files) + ([unit] if unit and unit.is_file() else []):
            h.update(p.name.encode() + b"\0" + p.read_bytes() + b"\0")
        return h.hexdigest()

    def go_back(self, channel: str, activate: Callable[[], None]) -> str:
        """Swap the version in use and the previous one; the newer of the two is then held back."""
        prev = self.previous(channel)
        target, before = version_of(prev, channel), version_of(self.current(channel), channel)
        if target is None or before is None:
            raise RulesError(f"{channel}: there is no previous version")
        self._no_pending(channel)
        incoming = self.root / channel / "stage"
        shutil.rmtree(incoming, ignore_errors=True)
        shutil.copytree(prev, incoming)
        try:
            self._put(channel, incoming, target, before, activate,
                      held=before if int(before) > int(target) else None, blame=False)
        except Exception as exc:
            with contextlib.suppress(OSError):
                self.note(channel, error=str(exc)[:600])
            raise RulesError(str(exc)) from exc
        finally:
            shutil.rmtree(incoming, ignore_errors=True)
        return f"{channel}: {before} -> {target}"


# --- read side (console, filter configuration): no root needed ------------------------------------------
def read_state(root: Path = BASE / "mkmg") -> dict[str, dict[str, Any]]:
    try:
        got = json.loads((root / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(got, dict):
        return {}
    out = {ch: v for ch, v in got.items() if isinstance(v, dict)}
    for v in out.values():  # damaged: as if it were not there, ``recover`` looks at the files then
        if not (isinstance(v.get("pending"), dict) and {"version", "before"} <= v["pending"].keys()):
            v["pending"] = None
    return out


def _index(root: Path) -> dict[str, Any]:
    try:
        got = json.loads((root / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return got if isinstance(got, dict) else {}


def read_index(root: Path = BASE / "mkmg") -> list[dict[str, Any]]:
    return _index(root).get("rules", [])


def score_in_use(rule: dict[str, Any], own: dict[str, float], both: dict[str, float]) -> float:
    """Score of a listed rule in the KAM instance: own, Custom Scores, DMARC as without KAM, the KAM set."""
    name = rule["name"]
    if name in own:
        return own[name]
    if name in both:
        return both[name]
    return (rule["stock"] or 0.0) if is_dmarc(name) else rule["score"]


def tables(own: dict[str, float], both: dict[str, float],
           root: Path = BASE / "mkmg") -> tuple[dict[str, float], dict[str, float]]:
    """For the filter: scores of the main instance; and the KAM scores of rules where they differ."""
    got = _index(root)
    main = {**got.get("stock", {}), **both}
    changed = {r["name"]: score_in_use(r, own, both) for r in got.get("rules", [])
               if r["stock"] is not None and score_in_use(r, own, both) != main.get(r["name"], r["stock"])}
    return main, changed


def scores_of(value: str) -> dict[str, float]:
    """``NAME=1.5 OTHER=0`` of kam.scores and spam.custom_scores."""
    return {n: float(v) for n, _eq, v in (e.partition("=") for e in items(value))}


def is_dmarc(name: str) -> bool:
    return "DMARC" in name


def render_scores(index: list[dict[str, Any]], own: dict[str, float], both: set[str] = frozenset()) -> str:
    """Site file of the KAM instance: DMARC rules as without KAM (ADR-0021 decides on DMARC), own scores.

    ``both``: rules with a score for both instances (spam.custom_scores, mkmg.cf) — left alone here."""
    lines = ["# Generated by `mkmg checks apply` (kam.scores). Do not edit: changes are overwritten."]
    lines += [f"score {r['name']} {float(r['stock'] or 0):g}" for r in index
              if is_dmarc(r["name"]) and r["name"] not in own and r["name"] not in both]
    lines += [f"score {n} {v:g}" for n, v in sorted(own.items())]
    return "\n".join(lines) + "\n"
