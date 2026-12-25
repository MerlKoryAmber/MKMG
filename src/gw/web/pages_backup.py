"""Configuration → Backup/Restore (ADR-0038).

The backup folder belongs to root: the page shows the list root left in ``backups.json`` and asks for the
rest through the root queue. Short requests are waited for here; a restore has a page of its own.
"""

from __future__ import annotations

import json
import re
import secrets
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response

from gw import backup, backup_root, rootreq
from gw.i18n import N_, tr
from gw.mail import retention
from gw.rules.store import _audit
from gw.settings import SettingsService
from gw.web import labels, pages_network, setting_forms
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
PATH = "/config/backup"
KEYS = ["backup.schedule", "backup.hour", "backup.keep_days", "backup.dir", "notify.backup"]
PARTS = (("rules", N_("Rules, objects and personal lists"),
          N_("The rules, objects and lists of the users here are replaced by those of the backup."), True),
         ("config", N_("Settings, console accounts, keys and certificates"),
          N_("Replaced by those of the backup. Ports, the network, the backup folder and your own account "
             "stay as they are. The console may restart."), False))
FILES = {"ad.secret": N_("Password of the AD account"), "mfa.secret": N_("Secret of MK 2FA"),
         "smtp.crt": N_("Certificate of the mail service"),
         "smtp.key": N_("Certificate of the mail service"), "console.crt": N_("Certificate of the console"),
         "console.key": N_("Certificate of the console")}
BUSY = N_("The server is busy with another task: try again in a minute.")
RUNNING = N_("The task is still running. Look at the list in a minute before you repeat it.")
FAILED = N_("The task failed: %(error)s")
SAFETY = re.compile(r"the state before it: (mkmg-[0-9-]+\.tgz)")
WAIT = 25  # seconds for a short request


def _index(w) -> list[dict[str, Any]]:
    try:
        return json.loads((Path(w.data_dir) / backup_root.INDEX).read_text(encoding="utf-8"))["backups"]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def _ask(w, kind: str, args: dict[str, Any], who: str) -> tuple[int | None, str]:
    """A root request and its answer; (None, ...) when it is not done in time: not started, or running."""
    rid = rootreq.submit(w.data_dir, kind, args, who)
    end = time.monotonic() + w.extra.get("root_wait", WAIT)
    while (res := rootreq.result(w.data_dir, rid)) is None:
        if time.monotonic() > end:
            rootreq.withdraw(w.data_dir, rid)
            return None, RUNNING if rootreq.running(w.data_dir) == rid else BUSY
        time.sleep(0.1)
    if kind == "backup-show":  # an answer for this page, not for the list of tasks
        (rootreq.dirs(w.data_dir)[1] / f"{rid}.json").unlink(missing_ok=True)
    return res.get("rc"), str(res.get("output", ""))


def refusal(text: str, lang: str) -> str:
    """A refusal of the root side: a msgid, or one with parameters and the setting it is about."""
    try:
        got = json.loads(text) if text.startswith("{") else None
    except ValueError:
        got = None
    if not isinstance(got, dict):
        return labels.error(ValueError(text), lang)
    exc = ValueError(str(got.get("text", "")))
    exc.ui, exc.params = got.get("ui"), got.get("params") or {}
    if not got.get("setting"):
        return labels.error(exc, lang)
    return f"{labels.setting(got['setting'], lang)}: {labels.setting_error(exc, lang)}"


def _problem(rc: int | None, text: str, lang: str) -> str:
    if rc == 0:
        return ""
    if rc is None:
        return tr(text, lang)
    if backup.FOREIGN in text:  # of the command, with its own words around
        return tr(backup.FOREIGN, lang)
    return refusal(text, lang) if rc == 3 else tr(FAILED, lang) % {"error": text[-600:]}


def _note(w, who: str, action: str, name: str) -> None:
    with w.factory() as session:
        _audit(session, who, action, name, None, None)
        session.commit()


def _page(request: Request, p, error: str = "", status: int = 200, posted=None, errors=None):
    from gw.web.pages_config import field_view

    w = web(request)
    with w.factory() as session:
        svc = SettingsService(session)
        fields = [field_view(svc, k, p.language, (posted or {}).get(k),
                             labels.setting_error((errors or {}).get(k), p.language)) for k in KEYS]
    rows = _index(w)
    for r in rows:
        r["problem"] = tr(r["problem"], p.language) if r.get("problem") else ""
    return render(request, "backup.html", p, tr("Configuration", p.language), status=status, error=error,
                  tabs=pages_network.tabs(p), tab="backup", backups=rows, fields=fields,
                  editable=p.can("edit_config"), min_password=backup.MIN_PASSWORD)


@router.get(PATH)
def page(request: Request):
    return _page(request, need(request, "view_config"))


@router.post(PATH)
async def settings(request: Request):
    p = need(request, "edit_config")
    data = await form(request, p)
    w = web(request)
    with w.factory() as session:
        svc = SettingsService(session)
        posted = setting_forms.collect(data, KEYS, svc.get)
        errors = svc.set_many(posted, actor(p)) if posted else {}
    if errors:
        return _page(request, p, tr("Nothing was saved: correct the marked fields.", p.language), 400,
                     posted, errors)
    if "backup.dir" in posted:  # another folder has another list
        rootreq.submit(w.data_dir, "backup-index", {}, actor(p))
    return back(PATH, "saved")


async def _short(request: Request, p, kind: str, args: dict[str, Any], ok: str, action: str = ""):
    """A short request from the list: back to the list, with its result."""
    w = web(request)
    try:
        rc, text = await run_in_threadpool(_ask, w, kind, args, actor(p))
    except rootreq.RequestError:
        return _page(request, p, tr(backup.MISSING, p.language), 400)
    problem = _problem(rc, text, p.language)
    if problem:
        return _page(request, p, problem, 400)
    if action:
        _note(w, actor(p), action, args.get("name") or text)
    return back(PATH, ok)


@router.post(PATH + "/create")
async def create(request: Request):
    p = need(request, "edit_config")
    await form(request, p)
    return await _short(request, p, "backup", {}, "backup_made")


@router.post(PATH + "/delete")
async def delete(request: Request):
    p = need(request, "edit_config")
    data = await form(request, p)
    return await _short(request, p, "backup-delete", {"name": str(data.get("name", ""))}, "deleted",
                        "backup.delete")


def _password(data: dict[str, Any], lang: str, twice: bool) -> str:
    """The problem with a typed password, empty when it is fine."""
    pw = str(data.get("password", ""))
    if not backup.MIN_PASSWORD <= len(pw) <= 256:
        text = tr("The password of the file: at least %(num)d characters.", lang)
        return text % {"num": backup.MIN_PASSWORD}
    if twice and pw != str(data.get("again", "")):
        return tr("The passwords are not the same.", lang)
    return ""


def _io(w) -> Path:
    path = Path(w.data_dir) / backup_root.IO_DIR
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


@router.post(PATH + "/download")
async def download(request: Request):
    """The file leaves the server encrypted: it holds keys and the AD password."""
    p = need(request, "edit_config")
    data = await form(request, p)
    w = web(request)
    name, token = str(data.get("name", "")), secrets.token_hex(16)
    problem = _password(data, p.language, twice=True)
    if problem:
        return _page(request, p, problem, 400)
    path = _io(w) / f"{token}.out"
    args = {"name": name, "token": token, "password": str(data["password"])}
    try:
        rc, text = await run_in_threadpool(_ask, w, "backup-give", args, actor(p))
    except rootreq.RequestError:
        return _page(request, p, tr(backup.MISSING, p.language), 400)
    problem = _problem(rc, text, p.language)
    if problem:
        return _page(request, p, problem, 400)
    try:
        blob = path.read_bytes()
    finally:
        path.unlink(missing_ok=True)
    _note(w, actor(p), "backup.download", name)
    disposition = f'attachment; filename="{name.removesuffix(".tgz")}.mkmg"'
    return Response(blob, media_type="application/octet-stream", headers={"Content-Disposition": disposition})


@router.post(PATH + "/upload")
async def upload(request: Request):
    p = need(request, "edit_config")
    size = request.headers.get("content-length", "")
    if not size.isdigit() or int(size) > backup.MAX_FILE:  # before the body is taken in
        return _page(request, p, tr(backup.TOO_LARGE, p.language), 413)
    data = await form(request, p)
    up = data.get("file")
    if not hasattr(up, "read") or not up.filename:
        return _page(request, p, tr("Choose the file of a backup.", p.language), 400)
    problem = _password(data, p.language, twice=False)
    blob = await up.read()
    await up.close()
    if not problem and not blob.startswith(backup.MAGIC):
        problem = tr(backup.NOT_OURS, p.language)
    if problem:
        return _page(request, p, problem, 400)
    token = secrets.token_hex(16)
    path = _io(web(request)) / f"{token}.in"
    path.write_bytes(blob)
    try:
        return await _short(request, p, "backup-take", {"token": token, "password": str(data["password"])},
                            "backup_uploaded", "backup.upload")
    finally:
        path.unlink(missing_ok=True)


# --- one backup --------------------------------------------------------------------------------------------
def _files(names: list[str], lang: str) -> list[str]:
    shown = [tr(FILES[n], lang) if n in FILES
             else f"{tr('DKIM key', lang)}: {n.removeprefix('dkim/').removesuffix('.key')}" for n in names]
    return list(dict.fromkeys(shown))


def _records(session, rows: list[list[Any]], lang: str) -> list[str]:
    """A shorter term in the backup deletes records for good at the next maintenance: say how many."""
    new = {k: v for k, _old, v in rows}
    out = []
    texts = {
        retention.MESSAGES: N_("Records of messages to be deleted at the next daily maintenance: %(num)d."),
        retention.ACTIONS: N_("Records of actions to be deleted at the next daily maintenance: %(num)d."),
    }
    for key, text in texts.items():
        n = retention.count(session, key, days=new.get(key), lifetime=new.get("queue.lifetime_days"))
        if n > retention.count(session, key):
            out.append(tr(text, lang) % {"num": n})
    return out


def _shown(key: str, value: Any, lang: str) -> str:
    from gw.web.pages_transfer import _value

    if value is None:
        return tr("long text", lang)
    if key.endswith(".comments"):
        return "; ".join(f"{k}: {v}" for k, v in setting_forms.comments_of(value).items()) or "—"
    return _value(key, value, lang)


def _part(session, part: str, got: dict[str, Any], files: list[str], lang: str) -> dict[str, Any]:
    if got.get("error"):
        return {"error": refusal(got["error"], lang), "changes": 0}
    n = lambda k: int(got.get(k, 0))  # noqa: E731
    if part == "rules":
        counts = [(tr("Rules", lang), n("rules_added"), n("rules_changed"), n("rules_removed")),
                  (tr("Objects", lang), n("groups_added"), n("groups_changed"), n("groups_removed")),
                  (tr("Entries of personal lists", lang), n("lists_added"), 0, n("lists_removed"))]
        settings, warn, files = [], [], []
    else:
        counts = [(tr("Console accounts", lang), n("users_added"), n("users_changed"), n("users_removed"))]
        rows = got.get("settings", [])
        settings = [(labels.setting(k, lang), *(_shown(k, v, lang) for v in pair)) for k, *pair in rows]
        warn = _records(session, rows, lang)
    changes = sum(sum(c[1:]) for c in counts) + len(settings) + len(files)
    return {"error": "", "changes": changes, "counts": counts, "settings": settings, "files": files,
            "warn": warn}


async def _open(request: Request, p, name: str, error: str = "", ticked: set[str] | None = None):
    w = web(request)
    try:
        rc, text = await run_in_threadpool(_ask, w, "backup-show", {"name": name}, actor(p))
    except rootreq.RequestError:
        return _page(request, p, tr(backup.MISSING, p.language), 404)
    problem = _problem(rc, text, p.language)
    if problem:
        return _page(request, p, problem, 400)
    got = json.loads(text)
    files = _files(got["files"], p.language)
    with w.factory() as session:
        parts = [{"id": i, "title": tr(title, p.language), "hint": tr(hint, p.language),
                  "ticked": default if ticked is None else i in ticked,
                  **_part(session, i, got["parts"][i], files, p.language)}
                 for i, title, hint, default in PARTS]
    return render(request, "backup_open.html", p, tr("Configuration", p.language), error=error,
                  status=400 if error else 200, tabs=pages_network.tabs(p), tab="backup",
                  backup=got, parts=parts)


@router.get(PATH + "/open")
async def open_page(request: Request, name: str = ""):
    return await _open(request, need(request, "edit_config"), name)


@router.post(PATH + "/restore")
async def restore(request: Request):
    p = need(request, "edit_config")
    for perm in ("edit_rules", "users"):
        need(request, perm)
    data = await form(request, p)
    name, parts = str(data.get("name", "")), [str(x) for x in data.get("part[]", [])]
    if not parts:
        return await _open(request, p, name, tr("Nothing is chosen.", p.language), set())
    try:
        rid = rootreq.submit(web(request).data_dir, "backup-restore", {"name": name, "parts": parts},
                             actor(p))
    except rootreq.RequestError:
        return _page(request, p, tr(backup.MISSING, p.language), 400)
    return back(f"{PATH}/task?id={rid}")


@router.get(PATH + "/task")
def task(request: Request, id: str = ""):  # noqa: A002 — the name in the address
    p = need(request, "edit_config")
    if not rootreq.REQ_ID.match(id):
        return back(PATH)
    res = rootreq.result(web(request).data_dir, id)
    ctx: dict[str, Any] = {"task": id, "state": "wait"}
    if res is not None:
        rc, text = res.get("rc"), str(res.get("output", ""))
        safety = SAFETY.search(text)
        ctx = {"task": id, "state": "done" if rc == 0 else "partly" if rc == 4 else "failed",
               "safety": safety[1] if safety else "", "detail": text.partition("\n")[2] if rc == 4 else "",
               "error": _problem(rc, text, p.language) if rc not in (0, 4) else ""}
    return render(request, "backup_task.html", p, tr("Configuration", p.language),
                  tabs=pages_network.tabs(p), tab="backup", **ctx)


@router.get(PATH + "/state")
def state(request: Request, id: str = ""):  # noqa: A002
    need(request, "edit_config")
    return JSONResponse({"state": "wait" if rootreq.result(web(request).data_dir, id) is None else "done"})
