"""The DKIM key in the import from another gateway (ADR-0034 п. 8). Keys are made here, never stored in git."""

from __future__ import annotations

import base64
import functools
import io
import json
import stat
import tarfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from sqlalchemy import select

from console_support import csrf
from gw import cli_console, rootreq
from gw.db.models import Audit
from gw.mail import dkim_sign
from gw.settings import SettingsService
from gw.transfer import backup, config, plan
from test_transfer import PATH, client, job_of, ticked, upload  # noqa: F401 — the fixture of the page
from transfer_support import FILES, Ruledb, make, office

NAME = "etc/pmg/dkim/claude.private"


@functools.cache
def pem(n: int = 0, bits: int = 2048, form=ser.PrivateFormat.PKCS8, password: bytes = b"") -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    lock = ser.BestAvailableEncryption(password) if password else ser.NoEncryption()
    return key.private_bytes(ser.Encoding.PEM, form, lock).decode()


def kept(text: str) -> str:
    return dkim_sign.imported(text.encode())[0]


def source(files: dict[str, str], conf: str | None = None) -> plan.Source:
    data = {**FILES, **files}
    if conf is not None:
        data["etc/pmg/pmg.conf"] = conf
    return plan.translate(backup.read(io.BytesIO(make(Ruledb(), data))))


@pytest.fixture()
def keys(tmp_path, monkeypatch):
    folder = tmp_path / "dkim"
    folder.mkdir()
    monkeypatch.setattr(dkim_sign, "DKIM_DIR", folder)
    return folder


@pytest.mark.parametrize("form", [ser.PrivateFormat.PKCS8, ser.PrivateFormat.TraditionalOpenSSL])
def test_the_key_of_the_selector_comes_with_the_signature(form):
    text = pem(form=form)
    s = source({NAME: text, "etc/pmg/dkim/old.private": pem(1)}).settings
    assert (s.key.selector, s.key.bits, s.key.pem) == ("claude", 2048, kept(text))
    single = {x.key: x.value for x in s.settings if x.rows is None}
    assert single["dkim.sign"] == "on" and single["dkim.selector"] == "claude"
    assert "PRIVATE" not in repr(s)


def test_only_the_key_in_use_is_read():
    data = backup.read(io.BytesIO(make(Ruledb(), {**FILES, NAME: pem(), "etc/pmg/dkim/old.private": pem(1)})))
    assert data.dkim_key == pem().encode()
    assert "PRIVATE" not in repr(data)
    assert not backup.read(io.BytesIO(make(Ruledb(), {**FILES, "etc/pmg/dkim/old.private": pem(1)}))).dkim_key


def test_a_selector_in_capitals_is_the_same_name_in_dns():
    s = source({"etc/pmg/dkim/Claude.private": pem()}, "section: admin\n\tdkim_sign 1\n\tdkim_selector Claude\n")
    assert s.settings.key.selector == "claude"
    assert {x.key: x.value for x in s.settings.settings}["dkim.selector"] == "claude"


def test_a_key_without_the_signature_does_not_turn_it_on():
    s = source({NAME: pem()}, "section: admin\n\tdkim_selector claude\n").settings
    assert s.key and "dkim.sign" not in {x.key for x in s.settings}


def _ec() -> str:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()


@pytest.mark.parametrize("make_key", [lambda: "claude-secret-text", _ec, lambda: pem(password=b"claude-pw")],
                         ids=["text", "ec", "password"])
def test_a_key_that_cannot_be_used_is_told_and_the_signature_stays_off(make_key):
    s = source({NAME: make_key()}).settings
    assert s.key is None and "dkim.sign" not in {x.key for x in s.settings}
    assert [x.reason[0] for x in s.skipped if x.reason[0] in (config.BAD_KEY, config.AFTER_KEY)] \
        == [config.BAD_KEY, config.AFTER_KEY]
    assert "claude-secret-text" not in repr(s) and "PRIVATE" not in repr(s)


def test_no_key_a_link_a_huge_file_or_another_folder():
    assert source({}).settings.key is None
    s = source({NAME: "x" * (backup.MAX_KEY + 1)}).settings
    assert s.key is None and config.BAD_KEY in [x.reason[0] for x in s.skipped]
    conf = "section: admin\n\tdkim_selector ../other\n"
    assert source({"etc/pmg/dkim/../other.private": pem()}, conf).settings.key is None
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in (("etc/pmg/pmg.conf", FILES["etc/pmg/pmg.conf"].encode()), ("etc/pmg/x", pem().encode())):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo(NAME)
        link.type, link.linkname = tarfile.SYMTYPE, "etc/pmg/x"
        t.addfile(link)
    out = backup.Backup()
    backup._config(buf.getvalue(), out)
    assert out.files and not out.dkim_key


def test_a_made_up_huge_key_is_refused_at_once():
    n = (1 << 16001) - 1  # the numbers are never looked at: the size is enough
    private = _der(b"\x02\x01\x00", *(_int(x) for x in (n, 65537, n - 2, (1 << 8001) - 1, (1 << 8000) + 1, 3, 3, 3)))
    text = ("-----BEGIN RSA PRIVATE KEY-----\n" + base64.encodebytes(private).decode()
            + "-----END RSA PRIVATE KEY-----\n").encode()
    assert len(text) < backup.MAX_KEY
    t = time.monotonic()
    with pytest.raises(ValueError):
        dkim_sign.imported(text)
    assert time.monotonic() - t < 2


def _der(*parts: bytes, tag: int = 0x30) -> bytes:
    body = b"".join(parts)
    size = len(body)
    head = bytes([size]) if size < 128 else bytes([0x82]) + size.to_bytes(2, "big")
    return bytes([tag]) + head + body


def _int(x: int) -> bytes:
    return _der(x.to_bytes(x.bit_length() // 8 + 1, "big"), tag=2)


def _row(session, src) -> plan.Row:
    (row,) = [r for s in plan.preview(session, src) if s.id == "dkim" for r in s.rows if r.id == plan.KEY]
    return row


def test_the_row_compares_with_the_key_kept_here(session, keys):
    src = source({NAME: pem()})
    assert (_row(session, src).state, _row(session, src).now) == ("new", 0)
    (keys / "claude.key").write_text(pem())  # the same key in another form
    assert _row(session, src).state == "same"
    (keys / "claude.key").write_text(pem(1))
    row = _row(session, src)
    assert (row.state, row.now, row.notes[0][0]) == ("changed", 2048, plan.KEY_REPLACED)


SIGN = {"set:dkim.sign", "set:dkim.selector"}


def test_the_signature_is_never_on_without_a_key(session, keys):
    src = source({NAME: pem()})
    with pytest.raises(plan.PlanError) as exc:
        plan.apply(session, src, SIGN, "add", "test", write=False)
    assert exc.value.ui == plan.NO_KEY
    with pytest.raises(plan.PlanError):  # on, but for our selector: no key either
        plan.apply(session, src, {"set:dkim.sign", plan.KEY}, "add", "test", write=False)
    plan.apply(session, src, SIGN | {plan.KEY}, "add", "test", write=False)
    with pytest.raises(plan.PlanError) as exc:  # the root task is done, but the key is not there
        plan.apply(session, src, SIGN | {plan.KEY}, "add", "test")
    assert exc.value.ui == plan.NO_KEY
    (keys / "claude.key").write_text(pem(1))
    with pytest.raises(plan.PlanError) as exc:  # our own key stays, DNS has the record of theirs
        plan.apply(session, src, SIGN, "add", "test", write=False)
    assert exc.value.ui == plan.OTHER_KEY
    (keys / "claude.key").write_text(pem())
    plan.apply(session, src, SIGN, "add", "test")
    assert SettingsService(session).get("dkim.sign") == "on"


def test_another_selector_under_a_working_signature_needs_its_key(session, keys):
    SettingsService(session).set("dkim.sign", "on", "test")
    src = source({}, "section: admin\n\tdkim_selector claude\n")
    with pytest.raises(plan.PlanError):
        plan.apply(session, src, {"set:dkim.selector"}, "add", "test", write=False)
    plan.apply(session, src, {"set:mail.message_size_limit_mb"}, "add", "test", write=False)


# --- root --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("args", [{}, {"selector": "../x", "pem": "a"}, {"selector": "claude", "pem": ""},
                                  {"selector": "claude", "pem": "ключ"}, {"selector": "claude", "pem": 1},
                                  {"selector": "claude", "pem": "a" * (rootreq.MAX_KEY + 1)}])
def test_the_request_is_checked(args):
    with pytest.raises(rootreq.RequestError) as exc:
        rootreq.check("dkim-import", args)
    assert "ключ" not in str(exc.value)


@pytest.fixture()
def owner(monkeypatch):
    """No root and no group mkmg on the machine of the tests."""
    import shutil

    done = []
    monkeypatch.setattr(shutil, "chown", lambda p, **kw: done.append((str(p), kw)))
    monkeypatch.setattr(cli_console, "_write_secret",
                        lambda p, text: Path(p).write_bytes(text.encode() + b"\n"))
    return done


def test_root_keeps_the_key_and_the_filter_signs_with_it(session, keys, owner):
    import dkim

    rc, out = cli_console.dkim_import("claude", pem())
    assert rc == 0 and "PRIVATE" not in out
    assert (keys / "claude.key").read_text() == kept(pem())
    svc = SettingsService(session)
    for key, value in (("dkim.selector", "claude"), ("mail.relay_domains", "example.local"), ("dkim.sign", "on")):
        svc.set(key, value, "test")
    signed = dkim_sign.Signer.load(svc).sign(b"From: a@example.local\nSubject: claude\n\nHello\n")
    record = dkim_sign.dns_record(pem().encode())
    assert record in out
    names = []
    assert dkim.verify(signed, dnsfunc=lambda name, **_kw: (names.append(name), record.encode())[1])
    assert names == [b"claude._domainkey.example.local."]


def test_root_replaces_ours_and_refuses_what_is_not_a_key(keys, owner):
    (keys / "claude.key").write_text(pem(1))
    rc, out = cli_console.dkim_import("claude", "claude-secret-text")
    assert rc == 1 and "claude-secret-text" not in out
    assert (keys / "claude.key").read_text() == pem(1)
    assert cli_console.dkim_import("claude", pem())[0] == 0
    assert (keys / "claude.key").read_text() == kept(pem())


# --- the page ---------------------------------------------------------------------------------------------
def _pending(tmp_path) -> dict:
    (path,) = rootreq.dirs(str(tmp_path / "data"))[0].glob("*.json")
    if hasattr(stat, "S_IMODE") and path.stat().st_uid:  # the console's own file, nobody else reads it
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    return json.loads(path.read_text(encoding="utf-8"))


def _finish(tmp_path, rc: int = 0) -> dict:
    req = _pending(tmp_path)
    todo, done = rootreq.dirs(str(tmp_path / "data"))
    done.mkdir(parents=True, exist_ok=True)
    out = {k: v for k, v in req.items() if k != "args"} | {
        "rc": rc, "state": "done", "done_at": datetime.now(UTC).isoformat(), "output": "claude-out"}
    (done / f"{req['id']}.json").write_text(json.dumps(out), encoding="utf-8")
    (todo / f"{req['id']}.json").unlink()
    return req


def _start(c) -> tuple[str, dict]:
    job = job_of(upload(c, make(office(), {**FILES, NAME: pem()})))
    page = c.get(f"{PATH}?job={job}").text
    assert "PRIVATE" not in page
    form = ticked(page)
    assert plan.KEY in form["row[]"] and "dkim" in form["section[]"]
    data = {"csrf": csrf(c, PATH), "job": job, "mode": "add", "go": "1", "section[]": ["dkim"],
            "row[]": form["row[]"]}
    assert c.post(PATH + "/choose", data=data, follow_redirects=False).status_code == 303
    return job, {"csrf": data["csrf"], "job": job}


@pytest.mark.parametrize("lang", ["en", "ru"])
def test_backup_then_the_key_then_the_settings(client, starter, tmp_path, keys, lang):  # noqa: F811
    from console_support import login

    login(client, "claude-admin", lang=lang)
    job, run = _start(client)
    client.post(PATH + "/run", data=run)
    assert _finish(tmp_path)["kind"] == "backup"  # nothing else was asked before it was ready
    page = client.post(PATH + "/run", data=run).text
    assert ("Ключ DKIM записывается." if lang == "ru" else "The DKIM key is being put in place.") in page
    assert 'name="cancel"' not in page and "PRIVATE" not in page
    client.post(PATH + "/run", data={**run, "cancel": "1"})  # too late: root may be writing it
    assert client.get(f"{PATH}/state?job={job}").json() == {"state": "wait"}
    starter.expire_all()
    assert SettingsService(starter).get("dkim.sign") == "off"
    req = _finish(tmp_path)
    assert (req["kind"], req["args"]["selector"], req["args"]["pem"]) == ("dkim-import", "claude", kept(pem()))
    (keys / "claude.key").write_text(req["args"]["pem"])
    assert client.get(f"{PATH}/state?job={job}").json() == {"state": "ready"}
    done = client.post(PATH + "/run", data=run).text
    assert ("на месте" if lang == "ru" else "in place") in done
    starter.expire_all()
    svc = SettingsService(starter)
    assert (svc.get("dkim.sign"), svc.get("dkim.selector")) == ("on", "claude")
    assert _pending(tmp_path)["kind"] == "apply"
    line = starter.scalars(select(Audit).where(Audit.action == "import.run")).one()
    assert json.loads(line.new_value)["dkim"] == 1
    assert not [a for a in starter.scalars(select(Audit)) if "PRIVATE" in f"{a.old_value}{a.new_value}"]
    assert client.app.state.web.extra["transfer_jobs"][job].source.settings.key is None


def test_a_key_that_was_not_written_stops_the_import(client, starter, tmp_path, keys):  # noqa: F811
    _job, run = _start(client)
    _finish(tmp_path)
    client.post(PATH + "/run", data=run)
    _finish(tmp_path, rc=1)
    page = client.post(PATH + "/run", data=run).text
    assert "The DKIM key could not be written, nothing was imported." in page
    assert plan.KEY in ticked(page)["row[]"]
    starter.expire_all()
    assert SettingsService(starter).get("dkim.sign") == "off"
    assert not starter.scalars(select(Audit).where(Audit.action == "import.run")).all()


def test_once_the_key_is_in_place_the_page_never_says_nothing_happened(client, starter, tmp_path,  # noqa: F811
                                                                       keys, monkeypatch):
    from gw.web import pages_transfer

    job, run = _start(client)
    _finish(tmp_path)
    client.post(PATH + "/run", data=run)
    monkeypatch.setattr(pages_transfer, "BACKUP_AGE", timedelta(0))  # the backup is old by now
    assert client.get(f"{PATH}/state?job={job}").json() == {"state": "wait"}
    _finish(tmp_path)  # root says it is done, and somebody has removed the file
    page = client.post(PATH + "/run", data=run).text
    assert "The DKIM key is in place already" in page and "nothing was imported" not in page
    starter.expire_all()
    assert SettingsService(starter).get("dkim.sign") == "off"


def test_the_signature_without_the_key_is_refused_before_the_backup(client, tmp_path, keys):  # noqa: F811
    job = job_of(upload(client, make(office(), {**FILES, NAME: pem()})))
    r = client.post(PATH + "/choose", data={"csrf": csrf(client, PATH), "job": job, "mode": "add", "go": "1",
                                            "section[]": ["dkim"], "row[]": sorted(SIGN)})
    assert r.status_code == 400 and "Tick the DKIM key too" in r.text
    assert not list(rootreq.dirs(str(tmp_path / "data"))[0].glob("*.json"))
