"""Backups of the settings and rules (ADR-0038): the file, the restore, the root side, the page."""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import tarfile
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from console_support import PASSWORD, add_users, csrf, login, make_client
from gw import backup, backup_db, backup_root, rootreq
from gw.backup import BackupError
from gw.db.models import Audit
from gw.db.models_console import ConsoleUser, UserList, WebSession
from gw.db.models_rules import Rule
from gw.rules import userlists
from gw.settings import REGISTRY, SettingError, SettingsService
from gw.web import auth

NOW = datetime(2026, 12, 20, 3, 7, tzinfo=UTC)
PATH = "/config/backup"


# --- the file ----------------------------------------------------------------------------------------------
def test_a_file_comes_back_as_it_was():
    db, files = {"rules": "claude Ж"}, {"ad.secret": b"s\n", "dkim/mkmg.key": b"k"}
    b = backup.unpack(backup.pack(db, files, NOW))
    assert (b.db, b.files, b.created_at) == (db, files, NOW.isoformat())


def _tar(members: dict[str, bytes], link: str = "") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo(link)
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/shadow"
            t.addfile(info)
    return buf.getvalue()


def _changed(**kw) -> bytes:
    """A backup with its members or its manifest changed."""
    with tarfile.open(fileobj=io.BytesIO(backup.pack({}, {"ad.secret": b"s"}, NOW))) as t:
        members = {m.name: t.extractfile(m).read() for m in t}
    manifest = json.loads(members["MANIFEST.json"])
    manifest |= kw.pop("manifest", {})
    for name, data in kw.pop("members", {}).items():
        members[name] = data
    if kw.pop("resum", False):
        import hashlib

        manifest["sha256"] = {n: hashlib.sha256(d).hexdigest() for n, d in members.items() if n != "MANIFEST.json"}
    return _tar(members | {"MANIFEST.json": json.dumps(manifest).encode()}, **kw)


@pytest.mark.parametrize(("data", "message"), [
    (b"claude", backup.NOT_OURS),
    (_tar({"x": b""}), backup.NOT_OURS),
    (_changed(link="files/smtp.key"), backup.NOT_OURS),
    (_changed(manifest={"format": 2}), backup.NEWER),
    (_changed(manifest={"version": "99.0.0"}), backup.NEWER),
    (_changed(members={"files/ad.secret": b"other"}), backup.DAMAGED),
    (_changed(members={"files/../../etc/passwd": b"x"}, resum=True), backup.DAMAGED),
    (_changed(members={"files/dkim/../x.key": b"x"}, resum=True), backup.DAMAGED),
    (_changed(members={"db.json": b"[]"}, resum=True), backup.DAMAGED),
    (backup.pack({}, {}, NOW)[:-20], backup.DAMAGED),
], ids=["not-tar", "no-manifest", "link", "format", "version", "sha", "path", "dkim-path", "db-type", "cut"])
def test_a_wrong_file_is_refused(data, message):
    with pytest.raises(BackupError) as exc:
        backup.unpack(data)
    assert str(exc.value) == message


def test_a_bomb_is_not_unpacked(monkeypatch):
    monkeypatch.setattr(backup, "MAX_UNPACKED", 1000)
    with pytest.raises(BackupError, match="too large"):
        backup.unpack(_tar({"db.json": b"\0" * 100_000}))


def test_encryption():
    blob = backup.encrypt(b"claude keys", "claude-pass-1")
    assert b"claude keys" not in blob and backup.decrypt(blob, "claude-pass-1") == b"claude keys"
    for bad, pw in ((blob, "claude-pass-2"), (blob[:-1] + bytes([blob[-1] ^ 1]), "claude-pass-1")):
        with pytest.raises(BackupError, match="does not fit"):
            backup.decrypt(bad, pw)
    with pytest.raises(BackupError, match="not a backup"):
        backup.decrypt(b"x" * 100, "claude-pass-1")


def test_the_folder(tmp_path):
    a, b = (backup.store(tmp_path / "bk", backup.pack({}, {}, NOW), NOW) for _ in range(2))
    assert (a.name, b.name) == ("mkmg-20261220-030700.tgz", "mkmg-20261220-030701.tgz")
    old = tmp_path / "bk" / "mkmg-20260101-000000.tgz"
    old.write_bytes(b"x")
    fresh = tmp_path / "bk" / "mkmg-20260102-000000.tgz"  # an old backup uploaded just now
    fresh.write_bytes(b"claude")
    for p, days in ((a, 20), (b, 20), (old, 15), (fresh, 13)):
        t = (NOW - timedelta(days=days)).timestamp()
        os.utime(p, (t, t))
    folder = tmp_path / "bk" / "mkmg-20260101-000000"  # of a release before
    (folder / "x").mkdir(parents=True)
    (tmp_path / "bk" / "notes").mkdir()
    assert backup.prune(tmp_path / "bk", 14, NOW, keep=a) == [folder.name, old.name, b.name]
    rows = backup.listing(tmp_path / "bk")
    assert {r["name"]: r["problem"] for r in rows} == {a.name: "", fresh.name: backup.NOT_OURS}
    assert (tmp_path / "bk" / "notes").exists()
    for name in ("../x", "mkmg-20260101-000000", "mkmg-20260101-000009.tgz", a.name + "\n"):
        with pytest.raises(BackupError, match="no such backup"):
            backup.load(tmp_path / "bk", name)


# --- the database ------------------------------------------------------------------------------------------
@pytest.fixture()
def filled(starter):
    add_users(starter)
    userlists.add(starter, "u@example.local", "welcome", "friend@example.org", "test")
    SettingsService(starter).set("quarantine.retention_days", 11, "test")
    return starter


def spoil(s) -> None:
    """Change something of every kind after the backup."""
    svc = SettingsService(s)
    svc.set("quarantine.retention_days", 3, "test")
    svc.set("mail.port_in", 2600, "test")
    svc.set("quarantine.link_series", "c1a0de", "test")
    s.delete(s.scalars(select(Rule)).first())
    s.delete(s.scalars(select(UserList)).one())
    s.commit()
    userlists.add(s, "u@example.local", "block", "bad@example.org", "test")
    auth.delete_user(s, "claude-helpdesk", "test")
    auth.add_user(s, "claude-new", "audit", PASSWORD, "test")
    auth.update_user(s, "claude-audit", "test", password="claude-Other-pass-1")


def state(s) -> dict:
    s.expire_all()
    return json.loads(json.dumps(backup_db.export(s)))


def test_everything_comes_back(filled):
    db = state(filled)
    spoil(filled)
    series = SettingsService(filled).get("quarantine.link_series")
    done = backup_db.restore(filled, db, ["rules", "config"], "web:claude-admin", "x.tgz")
    assert state(filled) == db
    assert (done["rules_added"], done["lists_added"], done["lists_removed"]) == (1, 1, 1)
    assert (done["users_added"], done["users_changed"], done["users_removed"]) == (1, 1, 1)
    assert done["settings"] == [["quarantine.retention_days", 3, 11]]
    svc = SettingsService(filled)  # of this server: not from the backup
    assert svc.get("mail.port_in") == 2600 and svc.get("quarantine.link_series") == series
    line = filled.scalars(select(Audit).where(Audit.action == "backup.restore")).one()
    assert (line.actor, line.object) == ("web:claude-admin", "x.tgz") and "scrypt" not in line.new_value


def test_a_trial_changes_nothing(filled):
    db = state(filled)
    spoil(filled)
    before, lines = state(filled), len(filled.scalars(select(Audit)).all())
    done = backup_db.restore(filled, db, ["rules", "config"], "root", write=False)
    assert done["rules_added"] == 1 and state(filled) == before
    assert len(filled.scalars(select(Audit)).all()) == lines


@pytest.mark.parametrize("part", ["rules", "config"])
def test_only_the_chosen_part(filled, part):
    db = state(filled)
    spoil(filled)
    before = state(filled)
    backup_db.restore(filled, db, [part], "web:claude-admin")
    after = state(filled)
    mine, other = (("rules", "lists"), ("settings", "users"))[::1 if part == "rules" else -1]
    assert all(after[k] == db[k] for k in mine) and all(after[k] == before[k] for k in other)


def test_the_one_who_restores_stays_signed_in_and_others_do_not(filled):
    db = state(filled)
    for n in ("claude-admin", "claude-audit"):
        auth.new_session(filled, "console", n, n.removeprefix("claude-"), "en")
    auth.update_user(filled, "claude-audit", "test", password="claude-Other-pass-1")
    auth.update_user(filled, "claude-admin", "test", password="claude-Other-pass-2")
    if not filled.scalars(select(WebSession).where(WebSession.user_name == "claude-audit")).all():
        auth.new_session(filled, "console", "claude-audit", "audit", "en")
    mine = filled.scalars(select(ConsoleUser.pw_hash).where(ConsoleUser.name == "claude-admin")).one()
    db["users"] = [u for u in db["users"] if u["name"] != "claude-admin"]
    backup_db.restore(filled, db, ["config"], "web:claude-admin")
    assert filled.scalars(select(ConsoleUser.pw_hash).where(ConsoleUser.name == "claude-admin")).one() == mine
    assert "claude-audit" not in filled.scalars(select(WebSession.user_name)).all()


@pytest.mark.parametrize(("change", "error"), [
    (lambda db: db.pop("lists"), BackupError),
    (lambda db: db.update(rules="groups: []\nrules: [{name: x, direction: sideways}]"), ValueError),
    (lambda db: db["settings"].update({"quarantine.retention_days": "claude"}), SettingError),
    (lambda db: db["users"][0].update(role="root"), BackupError),
    (lambda db: db["users"][0].update(pw_hash="plain"), BackupError),
    (lambda db: db.update(users=[]), BackupError),
    (lambda db: db["lists"].append(["u@example.local", "grey", "x@example.org"]), BackupError),
    (lambda db: db["lists"].append(["u@example.local", "block", "no such @ thing"]), BackupError),
])
def test_an_error_leaves_everything_as_it_was(filled, change, error):
    db = state(filled)
    spoil(filled)
    before = state(filled)
    change(db)
    with pytest.raises(error):
        backup_db.restore(filled, db, ["config", "rules"], "cli:root")
    assert state(filled) == before


def test_a_setting_of_another_release(filled):
    db = state(filled)
    db["settings"] |= {"gone.setting": 1}
    del db["settings"]["quarantine.retention_days"]
    SettingsService(filled).set("quarantine.retention_days", 5, "test")
    assert backup_db.restore(filled, db, ["config"], "web:claude-admin")["settings"] == []
    assert SettingsService(filled).get("quarantine.retention_days") == 5
    assert set(REGISTRY) >= backup_db.KEPT


# --- the root side -----------------------------------------------------------------------------------------
class FakeService:
    mkmg = "mkmg"

    def __init__(self, factory, folder) -> None:
        self.factory, self.folder, self.fail = factory, folder, ""

    def setting(self, key):
        with self.factory() as s:
            return str(self.folder) if key == "backup.dir" else SettingsService(s).get(key)

    def __call__(self, *args, stdin="", timeout=0):
        what = args[2]
        with self.factory() as s:
            if what == "export":
                return json.dumps(backup_db.export(s))
            if self.fail == what:
                raise BackupError("claude refused")
            parts = args[args.index("--part") + 1:args.index("--actor")]
            try:
                return json.dumps(backup_db.restore(s, json.loads(stdin), list(parts),
                                                    args[args.index("--actor") + 1], args[-1],
                                                    write=what == "restore"))
            except ValueError as exc:
                raise BackupError(str(exc)) from exc


def pem_pair(ed: bool = False) -> tuple[bytes, bytes]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519

    key = ed25519.Ed25519PrivateKey.generate() if ed else ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "gw.example.local")])
    crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
           .serial_number(1).not_valid_before(NOW).not_valid_after(NOW + timedelta(days=30))
           .sign(key, None if ed else hashes.SHA256()))
    return (crt.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


@pytest.fixture()
def host(filled, factory, tmp_path):
    etc, data = tmp_path / "etc", tmp_path / "data"
    for d in (etc / "dkim", etc / "tls", data / "tls", data / backup_root.IO_DIR):
        d.mkdir(parents=True)
    (etc / "ad.secret").write_bytes(b"first\n")
    (etc / "mail.key").write_bytes(b"never in a backup")
    (etc / "dkim" / "mkmg.key").write_bytes(b"dkim-1")
    for folder, who in ((etc, "smtp"), (data, "console")):
        crt, key = pem_pair()
        (folder / "tls" / f"{who}.crt").write_bytes(crt)
        (folder / "tls" / f"{who}.key").write_bytes(key)
    calls = []

    def run(argv, **_kw):
        calls.append(argv[1:])
        return subprocess.CompletedProcess(argv, run.rc, "", "claude trouble" if run.rc else "")

    run.rc = 0
    b = backup_root.Backups(str(data), FakeService(factory, tmp_path / "bk"), str(etc), now=lambda: b.at, run=run)
    b.at, b.calls, b.fake_run = NOW, calls, run
    return b


def names(host) -> list[str]:
    return [r["name"] for r in json.loads((host.data_dir / backup_root.INDEX).read_text())["backups"]]


def test_what_a_backup_holds(host):
    path, _ = host.make()
    b = backup.unpack(path.read_bytes())
    assert sorted(b.files) == ["ad.secret", "console.crt", "console.key", "dkim/mkmg.key", "smtp.crt", "smtp.key"]
    assert b"never in a backup" not in b"".join(b.files.values()) and set(b.db) == {
        "rules", "lists", "settings", "users"}


def test_restore_with_keys(host, filled):
    path, _ = host.make()
    db = state(filled)
    spoil(filled)
    (host.etc / "ad.secret").write_bytes(b"second\n")
    (host.etc / "dkim" / "mkmg.key").unlink()
    shown = host.show(path.name)
    assert shown["files"] == ["ad.secret", "dkim/mkmg.key"] and shown["parts"]["rules"]["rules_added"] == 1
    host.at += timedelta(hours=1)
    text = host.restore(path.name, ["rules", "config"], "web:claude-admin")
    assert state(filled) == db and (host.etc / "ad.secret").read_bytes() == b"first\n"
    assert (host.etc / "dkim" / "mkmg.key").read_bytes() == b"dkim-1"
    assert host.calls == [["postfix", "apply"], ["checks", "apply"]]  # the console kept its certificate
    safety = text.rpartition(" ")[2]
    assert names(host) == [safety, path.name]
    assert backup.unpack((host.root / safety).read_bytes()).files["ad.secret"] == b"second\n"


def test_another_certificate_restarts_the_console(host):
    path, _ = host.make()
    for suffix, blob in zip(("crt", "key"), pem_pair(), strict=True):
        (host.data_dir / "tls" / f"console.{suffix}").write_bytes(blob)
    host.restore(path.name, ["config"], "web:claude-admin")
    assert host.calls[-1] == ["restart", "mkmg-console"]


def test_the_rules_alone_touch_no_key_and_no_service(host):
    path, _ = host.make()
    (host.etc / "ad.secret").write_bytes(b"second\n")
    host.restore(path.name, ["rules"], "web:claude-admin")
    assert (host.etc / "ad.secret").read_bytes() == b"second\n" and host.calls == []


def test_a_refusal_of_the_database_brings_the_keys_back(host):
    path, _ = host.make()
    (host.etc / "ad.secret").write_bytes(b"second\n")
    (host.etc / "dkim" / "mkmg.key").unlink()
    host.service.fail = "restore"
    with pytest.raises(BackupError, match="claude refused"):
        host.restore(path.name, ["config"], "web:claude-admin")
    assert (host.etc / "ad.secret").read_bytes() == b"second\n" and not (host.etc / "dkim" / "mkmg.key").exists()
    assert host.calls == []


def test_a_key_of_another_certificate_is_refused_before_anything(host, filled):
    files = host.files() | {"smtp.key": pem_pair()[1]}
    path = backup.store(host.root, backup.pack(backup_db.export(filled), files, NOW), NOW)
    with pytest.raises(BackupError, match="damaged"):
        host.restore(path.name, ["config"], "web:claude-admin")
    assert [p.name for p in host.root.iterdir()] == [path.name] and host.calls == []


def test_restored_but_not_applied(host):
    path, _ = host.make()
    host.fake_run.rc = 1
    call = backup_root.handlers(lambda: host)["backup-restore"]
    rc, text = call({"name": path.name, "parts": ["config"], "actor": "web:claude-admin"})
    assert rc == 4 and "the state before it: mkmg-" in text and "claude trouble" in text


def test_out_of_the_server_and_in_again(host):
    path, _ = host.make()
    data, token = path.read_bytes(), "ab" * 16
    host.give(path.name, token, "claude-pass-1")
    out = host.data_dir / backup_root.IO_DIR / f"{token}.out"
    blob = out.read_bytes()
    assert data not in blob
    host.delete(path.name)
    assert names(host) == [] and not path.exists()
    out.rename(out.with_suffix(".in"))
    name = host.take(token, "claude-pass-1")
    assert (host.root / name).read_bytes() == data and names(host) == [name]
    assert list((host.data_dir / backup_root.IO_DIR).iterdir()) == []
    out.with_suffix(".in").write_bytes(blob)
    with pytest.raises(BackupError, match="does not fit"):
        host.take(token, "claude-pass-2")
    assert list((host.data_dir / backup_root.IO_DIR).iterdir()) == []


def test_a_folder_of_others_is_not_closed(tmp_path):
    (tmp_path / "log").mkdir()
    tmp_path.chmod(0o755)
    before = tmp_path.stat().st_mode
    with pytest.raises(BackupError) as exc:
        backup.store(tmp_path, b"x", NOW)
    assert str(exc.value) == backup.FOREIGN and tmp_path.stat().st_mode == before
    assert [p.name for p in tmp_path.iterdir()] == ["log"]


def test_a_certificate_with_an_ed25519_key(host):
    for suffix, blob in zip(("crt", "key"), pem_pair(ed=True), strict=True):
        (host.etc / "tls" / f"smtp.{suffix}").write_bytes(blob)
    path, _ = host.make()
    assert host.restore(path.name, ["config"], "web:claude-admin").startswith("restored")


def test_a_service_that_hangs_is_restored_but_not_applied(host):
    path, _ = host.make()

    def hang(argv, **_kw):
        raise subprocess.TimeoutExpired(argv, 600)

    host.run = hang
    rc, text = backup_root.handlers(lambda: host)["backup-restore"](
        {"name": path.name, "parts": ["config"], "actor": "web:claude-admin"})
    assert rc == 4 and "the state before it: mkmg-" in text and "TimeoutExpired" in text


def test_a_request_that_breaks_does_not_stop_the_queue(tmp_path):
    def broken(_args):
        raise AttributeError("claude-broken")

    ids = [rootreq.submit(str(tmp_path), k, {}, "web:claude-admin") for k in ("backup-index", "queue-flush")]
    n = rootreq.run_all(str(tmp_path), "mkmg", run=lambda a, **_k: subprocess.CompletedProcess(a, 0, "ok", ""),
                        special={"backup-index": broken})
    got = [rootreq.result(str(tmp_path), i) for i in ids]
    assert n == 2 and [r["rc"] for r in got] == [2, 0] and "claude-broken" in got[0]["output"]
    todo = rootreq.dirs(str(tmp_path))[0]
    assert list(todo.iterdir()) == [] and rootreq.running(str(tmp_path)) == ""
    (todo / f"{ids[0]}.json").mkdir()  # cannot be deleted as a file
    assert [rootreq.run_all(str(tmp_path), "mkmg") for _ in range(2)] == [1, 0]


def test_old_files_of_the_exchange_go(host):
    folder = host.data_dir / backup_root.IO_DIR
    for name, age in (("old.out", 4000), ("new.out", 10)):
        (folder / name).write_bytes(b"x")
        os.utime(folder / name, (time.time() - age,) * 2)
    host._io().close()
    assert [p.name for p in folder.iterdir()] == ["new.out"]


def test_a_short_write_goes_on(tmp_path, monkeypatch):
    real = os.write
    monkeypatch.setattr(rootreq.os, "write", lambda fd, data: real(fd, bytes(data[:3])))
    with rootreq.SafeDir(tmp_path) as d:
        d.write("x", b"0123456789", 0o600)
    assert (tmp_path / "x").read_bytes() == b"0123456789"


def test_a_refused_setting_is_told_in_the_language_of_the_console(filled, monkeypatch, capsys):
    from gw import cli_ops
    from gw.web import pages_backup

    db = state(filled)
    db["settings"]["quarantine.retention_days"] = 9999
    monkeypatch.setattr("gw.db.make_engine", lambda _u: None)
    monkeypatch.setattr("gw.db.make_session_factory", lambda _e: lambda: filled)
    monkeypatch.setattr(cli_ops.sys, "stdin", io.StringIO(json.dumps(db)))
    args = argparse.Namespace(what="restore", part=["config"], actor="cli:root", name="x")
    assert cli_ops.cmd_backup_db(argparse.Namespace(database_url=""), args) == 3
    text = pages_backup._problem(3, capsys.readouterr().err.strip(), "ru")
    assert "Срок хранения в карантине" in text and "365" in text and "quarantine." not in text
    db["settings"] |= {"quarantine.retention_days": 7, "spam.threshold_low": 9.0, "spam.threshold_mid": 5.0}
    monkeypatch.setattr(cli_ops.sys, "stdin", io.StringIO(json.dumps(db)))
    assert cli_ops.cmd_backup_db(argparse.Namespace(database_url=""), args) == 3
    text = pages_backup.refusal(capsys.readouterr().err.strip(), "ru")
    assert "≤" in text and "spam." not in text and "{" not in text


def test_once_a_day_from_the_hour_on(host, filled):
    svc = SettingsService(filled)
    svc.set("rules.timezone", "Europe/Moscow", "test")
    svc.set("backup.hour", 5, "test")

    def due(day, hour):  # Moscow time
        host.at = datetime(2026, 12, day, hour, 7, tzinfo=UTC) - timedelta(hours=3)
        return host.due()

    assert [due(20, 6), due(20, 7), due(21, 4), due(21, 5), due(21, 6)] == [True, False, False, True, False]
    assert due(24, 2) is True  # the server was off: at once, for the day before
    assert due(24, 5) is True
    (host.data_dir / backup_root.DAY).write_text("2030-01-01")  # the clock was wrong once
    assert [due(25, 6), due(25, 7)] == [True, False]
    svc.set("backup.schedule", "off", "test")
    assert due(26, 6) is False


@pytest.mark.parametrize(("kind", "args"), [
    ("backup-show", {"name": "../../etc/shadow"}), ("backup-delete", {"name": "mkmg-20261220-030700"}),
    ("backup-restore", {"name": "mkmg-20261220-030700.tgz", "parts": []}),
    ("backup-restore", {"name": "mkmg-20261220-030700.tgz", "parts": ["mail"]}),
    ("backup-give", {"name": "mkmg-20261220-030700.tgz", "token": "../x", "password": "claude-pass-1"}),
    ("backup-take", {"token": "ab" * 16, "password": "short"}),
])
def test_requests_of_a_wrong_shape(kind, args):
    with pytest.raises(rootreq.RequestError):
        rootreq.check(kind, args)


# --- the page ----------------------------------------------------------------------------------------------
@pytest.fixture()
def client(engine, host, vault, tmp_path):
    """The console with the root service beside it, in a thread."""
    c, _ = make_client(engine, vault, tmp_path, root_wait=10)
    stop = threading.Event()

    def run(argv, **_kw):  # `mkmg backup run`
        host.make()
        host.index()
        return subprocess.CompletedProcess(argv, 0, "backup OK", "")

    def root():
        while not stop.is_set():
            if not c.paused:
                rootreq.run_all(str(host.data_dir), "mkmg", run=run, special=backup_root.handlers(lambda: host))
            time.sleep(0.02)

    c.paused = False
    t = threading.Thread(target=root)
    t.start()
    login(c, "claude-admin", lang="ru")
    yield c
    stop.set()
    t.join()


def post(client, what="", files=None, **data):
    return client.post(PATH + what, data={"csrf": csrf(client, PATH), **data}, files=files)


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_from_a_backup_to_the_restore(client, host, filled, lang):
    login(client, "claude-admin", lang=lang)
    page = post(client, "/create").text
    assert {"en": "The backup is made.", "ru": "Копия сделана."}[lang] in page
    [name] = names(host)
    db = state(filled)
    spoil(filled)
    page = client.get(f"{PATH}/open?name={name}").text
    assert {"en": "changes: 3", "ru": "изменений: 3"}[lang] in page
    assert {"en": "changes: 4", "ru": "изменений: 4"}[lang] in page and "rules_added" not in page
    assert not list(rootreq.dirs(str(host.data_dir))[1].glob("*show*"))
    page = post(client, "/restore", name=name).text
    assert {"en": "Nothing is chosen.", "ru": "Ничего не выбрано."}[lang] in page
    r = client.post(PATH + "/restore", data={"csrf": csrf(client, PATH), "name": name, "part[]": ["rules", "config"]})
    task = r.url.params["id"]
    for _ in range(200):
        if client.get(f"{PATH}/state?id={task}").json()["state"] == "done":
            break
        time.sleep(0.05)
    page = client.get(f"{PATH}/task?id={task}").text
    assert {"en": "The backup is restored.", "ru": "Восстановлено."}[lang] in page
    assert state(filled) == db and names(host)[0] in page and len(names(host)) == 2


def test_download_and_upload(client, host, filled):
    post(client, "/create")
    [name] = names(host)
    pw = {"password": "claude-pass-1", "again": "claude-pass-1"}
    assert "не короче 8" in post(client, "/download", name=name, password="short", again="short").text
    assert "Пароли не совпадают" in post(client, "/download", name=name, **(pw | {"again": "x" * 9})).text
    r = post(client, "/download", name=name, **pw)
    assert r.headers["content-disposition"] == f'attachment; filename="{name[:-4]}.mkmg"'
    assert backup.decrypt(r.content, "claude-pass-1") == (host.root / name).read_bytes()
    post(client, "/delete", name=name)
    assert names(host) == []
    up = {"file": ("x.mkmg", r.content)}
    assert "Пароль не подходит" in post(client, "/upload", files=up, password="claude-pass-2").text
    assert "не резервная копия" in post(client, "/upload", files={"file": ("x", b"y" * 200)}, **pw).text
    assert "Копия добавлена" in post(client, "/upload", files=up, password="claude-pass-1").text
    assert names(host) == [name] and list((host.data_dir / backup_root.IO_DIR).iterdir()) == []
    done = filled.scalars(select(Audit.action).where(Audit.action.like("backup.%"))).all()
    assert done == ["backup.download", "backup.delete", "backup.upload"]
    text = "".join(p.read_text() for p in rootreq.dirs(str(host.data_dir))[1].iterdir())
    assert "claude-pass" not in text


def test_a_busy_server_and_a_backup_that_is_gone(client, host):
    client.app.state.web.extra["root_wait"] = 0.2
    client.paused = True
    time.sleep(0.1)
    assert "Сервер занят" in client.get(f"{PATH}/open?name=mkmg-20261220-030700.tgz").text
    assert not list(rootreq.dirs(str(host.data_dir))[0].glob("*.json"))  # withdrawn
    client.app.state.web.extra["root_wait"] = 10
    client.paused = False
    for name in ("mkmg-20261220-030700.tgz", "../x"):
        assert "Такой копии больше нет" in client.get(f"{PATH}/open", params={"name": name}).text


def test_a_task_that_takes_longer_than_the_page_waits(client, host, monkeypatch):
    real = host._make

    def slow(*a):
        time.sleep(1)
        return real(*a)

    monkeypatch.setattr(host, "_make", slow)
    client.app.state.web.extra["root_wait"] = 0.5
    assert "Задача ещё выполняется" in post(client, "/create").text


def test_a_refusal_in_the_list_of_tasks(client, host):
    done = rootreq.dirs(str(host.data_dir))[1]
    done.mkdir(exist_ok=True)
    rid = "20261220030700-0123abcd"
    text = json.dumps({"ui": "Invalid value", "params": {}, "setting": "quarantine.retention_days", "text": "x"})
    (done / f"{rid}.json").write_text(json.dumps({"id": rid, "kind": "backup-restore", "actor": "web:claude-admin",
                                                  "rc": 3, "output": text, "state": "done"}))
    page = client.get("/admin?tab=tasks").text
    assert "Срок хранения в карантине" in page and "retention_days" not in page


def test_comments_are_shown_as_text():
    from gw.web import pages_backup

    key = next(k for k in REGISTRY if k.endswith(".comments"))
    assert pages_backup._shown(key, '{"example.local": "claude"}', "en") == "example.local: claude"
    assert pages_backup._shown(key, "", "en") == "—"


def test_a_shorter_term_is_told(client, host, filled):
    from gw.db.models import Message

    SettingsService(filled).set("tracking.message_days", 30, "test")
    post(client, "/create")
    SettingsService(filled).set("tracking.message_days", 300, "test")
    filled.add(Message(gw_id="gw-claude-old", port=25, direction="in", size=1, outcome="delivered",
                       received_at=datetime.now(UTC) - timedelta(days=100)))
    filled.commit()
    page = client.get(f"{PATH}/open?name={names(host)[0]}").text
    assert "будет удалено записей о письмах: 1" in page


def test_rights(client, host):
    post(client, "/create")
    [name] = names(host)
    login(client, "claude-audit")
    page = client.get(PATH).text
    assert name in page and "Backup now" not in page and "Download" not in page
    assert client.get(f"{PATH}/open?name={name}").status_code == 403
    token = csrf(client, PATH)
    for what in ("", "/create", "/delete", "/download", "/upload", "/restore"):
        assert client.post(PATH + what, data={"csrf": token, "name": name}).status_code == 403, what
    login(client, "claude-qmanager")
    assert client.get(PATH).status_code == 403


def test_settings_of_the_page(client, filled):
    assert "Час ежедневной копии" in client.get(PATH).text
    post(client, **{"backup.hour": "4"})
    filled.expire_all()
    assert SettingsService(filled).get("backup.hour") == 4
    assert "Ничего не сохранено" in post(client, **{"backup.hour": "24"}).text
