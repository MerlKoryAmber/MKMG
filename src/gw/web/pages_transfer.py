"""Configuration, tab "Import from another gateway" (ADR-0034): upload a backup, choose what to take, import.

The file is read from the upload and never kept; what was read of it (no passwords; of the keys only the
DKIM one) stays in the memory of the console, for two hours after it was last used. Our own backup is made
before anything is written, then root puts the DKIM key in place, then the rest is written at once.
"""

from __future__ import annotations

import secrets
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError

from gw import rootreq
from gw.i18n import N_, tr
from gw.rules.engine import RuleError
from gw.settings.registry import REGISTRY, SettingError
from gw.transfer import backup as source_backup
from gw.transfer import plan
from gw.web import labels, pages_network, setting_forms
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
PATH = "/config/import"
MAX_UPLOAD = 256 << 20
KEEP = timedelta(hours=2)
MAX_JOBS = 3
BACKUP_AGE = timedelta(minutes=30)  # an older one is made again
BACKUP_FAILED = N_("The backup of the gateway failed, nothing was imported.")
KEY_STAYS = N_("The DKIM key is in place already, nothing else was imported. The key that was here before "
               "is in the backup made before the import.")
KEY_FAILED = N_("The DKIM key could not be written, nothing was imported.")
LISTS = {"welcome": N_("User Welcomelist"), "block": N_("User Blocklist")}
_LOCK = threading.Lock()  # one import at a time
_READ = threading.Lock()  # and one file: a large one takes much of the memory of the console


def _jobs(w) -> dict[str, plan.Job]:
    jobs = w.extra.setdefault("transfer_jobs", {})
    now = datetime.now(UTC)
    for token in [t for t, j in jobs.items() if now - j.used > KEEP]:
        del jobs[token]
    return jobs


def _job(request: Request, token: str, who: str) -> plan.Job | None:
    job = _jobs(web(request)).get(token)
    if job is None or job.actor != who:
        return None
    job.used = datetime.now(UTC)  # a long backup does not make it expire: the page keeps asking
    return job


# --- texts -------------------------------------------------------------------------------------------------
def note_text(note: plan.Note, lang: str) -> str:
    msgid, params = note
    shown = {k: note_text(v, lang) if isinstance(v, tuple) else v for k, v in params.items()}
    return tr(msgid, lang).format(**shown)


def _value(key: str, value: Any, lang: str) -> str:
    from gw.web.pages_config import CHOICE_LABELS

    d = REGISTRY[key]
    if d.choices:
        return tr(CHOICE_LABELS.get(str(value), str(value)), lang)
    if value in ("", None):
        return "—"
    if isinstance(value, float):
        value = f"{value:g}"
    return f"{value} {tr(d.unit, lang)}" if d.unit else str(value)


def _row(r: plan.Row, lang: str) -> dict[str, Any]:
    from gw.web.pages_objects import describe

    out = {"id": r.id, "title": r.title, "same": r.state == "same", "broken": r.broken,
           "direction": r.direction, "enabled": r.enabled, "enabled_there": r.enabled_there,
           "notes": [note_text(n, lang) for n in r.notes], "now": "", "new": "", "added": r.added}
    if r.id == plan.KEY:
        out["title"] = tr(r.title, lang)
        out["now"], out["new"] = (tr("RSA, %(num)d bits", lang) % {"num": n} if n else "—"
                                  for n in (r.now, r.new))
    elif r.key:
        out["title"] = labels.setting(r.key, lang)
        if r.added is None:
            out["now"], out["new"] = _value(r.key, r.now, lang), _value(r.key, r.new, lang)
        else:
            out["now"] = setting_forms.items(str(r.now))
            out["new"] = setting_forms.items(str(r.new))
    elif r.count is not None:
        out["title"] = tr(LISTS[r.title], lang)
        out["count"] = r.count
    elif r.objects:
        out["new"] = "; ".join(describe(t, v, lang) for t, v in r.objects)
    return out


def _backup_state(w, job: plan.Job) -> tuple[str, str]:
    """(wait | ready | failed, the end of its output)."""
    res = rootreq.result(w.data_dir, job.backup)
    if res is None:
        return "wait", ""
    if res.get("rc") != 0 or res.get("kind") != "backup":
        return "failed", str(res.get("output", ""))[-500:]
    done = datetime.fromisoformat(res["done_at"])
    return ("ready", "") if datetime.now(UTC) - done < BACKUP_AGE else ("failed", "")


def _state(w, job: plan.Job) -> tuple[str, str, str]:
    """(wait | ready | failed, what failed, the end of its output): our own backup, then the DKIM key."""
    if not job.key_request:
        state, output = _backup_state(w, job)
        if state != "ready":
            return state, BACKUP_FAILED, output
    else:  # the backup was good when the key was asked for: however late it is, the import goes on to its end
        res = rootreq.result(w.data_dir, job.key_request)
        if res is None:
            return "wait", "", ""
        if res.get("rc") != 0 or res.get("kind") != "dkim-import":
            return "failed", KEY_FAILED, str(res.get("output", ""))[-500:]
    return "ready", "", ""


def _page(request: Request, p, token: str = "", error: str = "", status: int = 200):
    w = web(request)
    job = _job(request, token, actor(p)) if token else None
    if token and job is None and not error:
        error = tr("The uploaded backup is no longer kept: upload it again.", p.language)
        status = 404
    ctx: dict[str, Any] = {"job": None, "step": "upload"}
    if job is not None:
        ctx |= {"job": token, "filename": job.filename, "source_version": job.source.version,
                "mode": job.mode}
        if job.report is not None:
            ctx |= {"step": "done", "report": job.report}
        elif job.backup:
            state, what, output = _state(w, job)
            ctx["key_stage"] = bool(job.key_request)
            if state == "failed":
                job.backup = job.key_request = ""
                failed = tr(what, p.language)
                error = error or (f"{failed}\n{output}" if output else failed)
            ctx["step"] = "choose" if state == "failed" else "wait"
            ctx["ready"] = state == "ready"
        else:
            ctx["step"] = "choose"
        if ctx["step"] == "choose":
            ctx |= _choice(w, job, p.language)
    return render(request, "transfer.html", p, tr("Configuration", p.language), status=status,
                  tabs=pages_network.tabs(p), tab="import", error=error, **ctx)


def _choice(w, job: plan.Job, lang: str) -> dict[str, Any]:
    with w.factory() as session:
        sections = plan.preview(session, job.source, job.mode)
    out = []
    for s in sections:
        rows = [_row(r, lang) for r in s.rows]
        for r in rows:
            r["ticked"] = not r["same"] and (job.chosen is None or r["id"] in job.chosen)
        ticked = s.ticked if job.chosen is None else s.id in job.ticked
        out.append({"id": s.id, "title": tr(s.title, lang), "hint": tr(s.hint, lang), "rows": rows,
                    "changes": sum(not r["same"] for r in rows), "ticked": ticked})
    skipped = [{"name": tr(x.name, lang), "value": x.value, "reason": note_text(x.reason, lang)}
               for x in job.source.settings.skipped]
    return {"sections": out, "skipped": skipped}


# --- requests ---------------------------------------------------------------------------------------------
@router.get(PATH)
def page(request: Request, job: str = ""):
    return _page(request, need(request, "edit_config"), job)


@router.get(PATH + "/state")
def state(request: Request, job: str = ""):
    p = need(request, "edit_config")
    found = _job(request, job, actor(p))
    if found is None or not found.backup:
        return JSONResponse({"state": "gone"})
    return JSONResponse({"state": _state(web(request), found)[0]})


def _translate(fh) -> plan.Source:
    with _READ:
        return plan.translate(source_backup.read(fh))


@router.post(PATH)
async def upload(request: Request):
    p = need(request, "edit_config")
    size = request.headers.get("content-length", "")
    if not size.isdigit() or int(size) > MAX_UPLOAD:  # before the body is taken in
        return _page(request, p, error=tr(source_backup.TOO_LARGE, p.language), status=413)
    data = await form(request, p)
    up = data.get("file")
    if not hasattr(up, "file") or not up.filename:
        return _page(request, p, error=tr("Choose the backup file.", p.language), status=400)
    try:
        source = await run_in_threadpool(_translate, up.file)
    except source_backup.BackupError as exc:
        return _page(request, p, error=tr(exc.ui, p.language), status=400)
    finally:
        await up.close()
    jobs = _jobs(web(request))
    while len(jobs) >= MAX_JOBS:
        del jobs[next(iter(jobs))]
    token = secrets.token_hex(16)
    jobs[token] = plan.Job(source, actor(p), up.filename[:200])
    return back(f"{PATH}?job={token}")


def _many(data: dict[str, Any], key: str) -> set[str]:
    return {str(x) for x in data.get(key, [])}


@router.post(PATH + "/choose")
async def choose(request: Request):
    """Keep the choice; then switch how the rules are added, or start our own backup and wait for it."""
    p = need(request, "edit_config")
    need(request, "edit_rules")
    data = await form(request, p)
    token = str(data.get("job", ""))
    job = _job(request, token, actor(p))
    if job is None or job.report is not None or job.backup:
        return back(f"{PATH}?job={token}")
    mode = str(data.get("mode", job.mode))
    switched = mode != job.mode and mode in plan.MODES
    job.mode = mode if mode in plan.MODES else job.mode
    job.chosen, job.ticked = _many(data, "row[]"), _many(data, "section[]")
    if switched:  # another way offers other rules: all of them, as at first
        job.chosen |= {f"rule:{r.source_id}" for r in job.source.rules.rules}
        job.ticked.add("rules")
    if switched or data.get("switch"):
        return back(f"{PATH}?job={token}")
    w = web(request)
    chosen = _effective(w, job)
    if not chosen:
        return _page(request, p, token, error=tr("Nothing is chosen.", p.language), status=400)
    problem = await run_in_threadpool(_write, w, job, chosen, actor(p), p.language, False)
    if problem:
        return _page(request, p, token, error=problem, status=400)
    if job.backup or job.report is not None:  # pressed twice: one backup is enough
        return back(f"{PATH}?job={token}")
    job.backup = rootreq.submit(web(request).data_dir, "backup", {}, actor(p))
    return back(f"{PATH}?job={token}")


def _effective(w, job: plan.Job) -> set[str]:
    """The rows to write: ticked, in a ticked section, and still a change."""
    with w.factory() as session:
        return {r.id for s in plan.preview(session, job.source, job.mode) if s.id in job.ticked
                for r in s.changes if r.id in (job.chosen or set())}


def _write(w, job: plan.Job, chosen: set[str], who: str, lang: str, write: bool) -> str:
    """Import, or only try it (``write=False``). Returns the text of the error."""
    with _LOCK:
        if job.report is not None:
            return ""
        try:
            with w.factory() as session:
                report = plan.apply(session, job.source, chosen, job.mode, who, write,
                                    key_written=bool(job.key_request))
        except SettingError as exc:
            return labels.setting_error(exc, lang)
        except (RuleError, plan.PlanError) as exc:
            return labels.error(exc, lang)
        except OperationalError:  # the database stopped one of two writers
            return tr(plan.CHANGED, lang)
        if write:
            job.report = report
            job.source.settings.key = None  # it is in place: no need to hold it any longer
            if report.settings:
                rootreq.submit(w.data_dir, "apply", {}, who)
    return ""


@router.post(PATH + "/run")
async def run(request: Request):
    p = need(request, "edit_config")
    need(request, "edit_rules")
    data = await form(request, p)
    token = str(data.get("job", ""))
    job = _job(request, token, actor(p))
    if job is None or job.report is not None or not job.backup:
        return back(f"{PATH}?job={token}")
    w = web(request)
    if data.get("cancel") and not job.key_request:
        rootreq.withdraw(w.data_dir, job.backup)
        job.backup = ""
        return back(f"{PATH}?job={token}")
    if _state(w, job)[0] != "ready":
        return back(f"{PATH}?job={token}")
    chosen = _effective(w, job)
    key = job.source.settings.key
    if plan.KEY in chosen and key and not job.key_request:
        asked = {"selector": key.selector, "pem": key.pem}
        job.key_request = rootreq.submit(w.data_dir, "dkim-import", asked, actor(p))
        return back(f"{PATH}?job={token}")
    problem = await run_in_threadpool(_write, w, job, chosen, actor(p), p.language, True)
    if problem:
        if job.key_request:
            problem = f"{problem}\n{tr(KEY_STAYS, p.language)}"
        job.backup = job.key_request = ""
        return _page(request, p, token, error=problem, status=400)
    return back(f"{PATH}?job={token}")
