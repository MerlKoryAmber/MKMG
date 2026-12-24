"""Action Objects (ADR-0019): the built-in final actions and the administrator's action objects.

An action object is created once (type and its values) and chosen in any number of rules.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from sqlalchemy import select

from gw.db.models_rules import ObjectGroup
from gw.i18n import tr
from gw.rules import actions, edit
from gw.rules.engine import OWN, RuleError
from gw.web import labels
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
TYPES = OWN
TARGETS = ("__SENDER__", "__ADMIN__", "__RCPT__")


def params_from_form(type_: str, data: dict[str, Any]) -> dict[str, Any]:
    """The values of one action type from its window (the checks are the engine's)."""
    def text(key: str) -> str:
        return str(data.get(key, "")).strip()

    if type_ == "header":
        return {"field": text("field"), "value": str(data.get("value", ""))}
    if type_ == "header_remove":
        return {"field": text("field")}
    if type_ == "subject_tag":
        return {"tag": text("tag"), "position": "suffix" if data.get("position") == "suffix" else "prefix"}
    if type_ == "remove_attachments":
        return {"quarantine": data.get("quarantine") == "1"}
    if type_ == "disclaimer":
        return {"text": text("text"), "separator": data.get("separator") == "1"}
    if type_ in ("redirect", "bcc"):
        out: dict[str, Any] = {"to": text("to")}
        if type_ == "bcc":
            out["original"] = data.get("original") == "1"
        return out
    if type_ == "route":
        return {"host": text("host")}
    if type_ == "notify":
        target = data.get("target")
        return {"to": target if target in TARGETS else text("to")}
    if type_ == "tag":
        return {"tag": text("tag")}
    if type_ == "add_points":
        raw = text("points").replace(",", ".").replace("−", "-")
        try:
            return {"points": float(raw)}
        except ValueError:
            return {"points": raw}  # refused by the check of the engine, with its words
    raise RuleError("choose an action type")


def _page(request: Request, p, error: str = "", status: int = 200, reopen: dict | None = None):
    from gw.mail.dispatch import delivery_hosts
    from gw.settings import SettingsService
    from gw.web.pages_filter import describe_actions
    from gw.web.pages_objects import ACTIONS, SCORE_SETTINGS

    hints = {k: (lbl, h) for k, lbl, h in ACTIONS}
    with web(request).factory() as session:
        built = [{"name": n, "label": tr(lbl, p.language),
                  "hint": tr(hints.get(d["type"], ("", ""))[1], p.language),
                  "used": edit.rules_using(session, n)} for n, (d, lbl) in actions.BUILTIN.items()]
        own = []
        for g in session.scalars(select(ObjectGroup).where(ObjectGroup.kind == actions.KIND)
                                 .order_by(ObjectGroup.name)):
            item = g.items[0] if g.items else None
            if item is None:
                continue
            desc = actions.describe(item.type, item.value)
            own.append({"id": g.id, "name": g.name, "type": item.type,
                        "type_label": tr(hints.get(item.type, (item.type, ""))[0], p.language),
                        "summary": describe_actions([desc], p.language)[0], "values": desc,
                        "used": edit.rules_using(session, g.name)})
        s = SettingsService(session)
        hosts = sorted(delivery_hosts(s.get("mail.delivery_hosts")))
        thresholds = [f"{float(s.get(k)):g}" for k in SCORE_SETTINGS]
    types = [(t, tr(hints[t][0], p.language), tr(hints[t][1], p.language)) for t in TYPES if t in hints]
    return render(request, "actions.html", p, tr("Action Objects", p.language), status=status, built=built,
                  own=own, types=types, hosts=hosts, thresholds=thresholds, editable=p.can("edit_rules"),
                  error="" if reopen else error, dialog_error=error if reopen else "", reopen=reopen)


@router.get("/objects/action")
def actions_page(request: Request):
    p = need(request, "view_rules")
    return _page(request, p)


@router.post("/objects/action")
async def actions_save(request: Request):
    p = need(request, "edit_rules")
    data = await form(request, p)
    gid = int(data["id"]) if str(data.get("id", "")).isdigit() else None
    with web(request).factory() as session:
        try:
            if data.get("op") == "delete" and gid is not None:
                g = session.get(ObjectGroup, gid)
                if g is None or g.kind != actions.KIND:
                    raise RuleError("no such group")
                edit.delete_group(session, gid, actor(p))
                return back("/objects/action", "deleted")
            type_ = str(data.get("type", ""))
            if type_ not in TYPES:
                raise RuleError("choose an action type")
            if gid is not None:
                g = session.get(ObjectGroup, gid)
                if g is None or g.kind != actions.KIND:
                    raise RuleError("no such group")
            params = params_from_form(type_, data)
            edit.save_action(session, str(data.get("name", "")), type_, params, actor(p), gid)
        except (RuleError, ValueError, KeyError) as exc:
            session.rollback()
            typed = {k: v for k, v in data.items() if k != "csrf"}
            return _page(request, p, labels.error(exc, p.language), 400, reopen=typed)
    return back("/objects/action", "saved")
