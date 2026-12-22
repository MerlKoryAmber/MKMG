"""Mail Filter (ADR-0019): the rules on the left, the chosen rule on the right.

The rule is built from objects: From / To (Who), What, When and Action objects. Every add or remove is
saved at once (a new rule version and an audit line); the order is changed by dragging.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import select

from gw.db.models_rules import ObjectGroup, Rule, RuleVersion
from gw.i18n import N_, tr
from gw.rules import actions, edit, store
from gw.rules.engine import FINAL, RuleError
from gw.web import labels
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
QKIND_LABELS = {"spam": "Spam", "virus": "Virus", "attachment": "Attachment"}
ANY = "*any*"  # the first choice of a block's list: no objects, matches any
ANY_LABELS = {"from": N_("Any sender"), "to": N_("Any recipient"), "what": N_("Any content"),
              "when": N_("Any time")}
BLOCKS = (("from", "who", N_("From")), ("to", "who", N_("To")), ("what", "what", N_("What")),
          ("when", "when", N_("When")), ("actions", actions.KIND, N_("Action")))


def describe_actions(descs: list[dict[str, Any]], lang: str) -> list[str]:
    out = []
    for a in descs:
        t = a.get("type")
        simple = {"accept": "Accept (deliver)", "block": "Block", "bounce": "Bounce (report to the sender)",
                  "drop": "Drop (no report)"}
        if t in simple:
            out.append(tr(simple[t], lang))
        elif t == "disclaimer":
            text = " ".join(str(a.get("text", "")).split())
            out.append(tr("Disclaimer", lang) + (f": {text[:40]}…" if len(text) > 40 else f": {text}"))
        elif t == "header_remove":
            out.append(tr("Remove header", lang) + f": {a.get('field')}")
        elif t == "subject_tag":
            out.append(tr("Tag the subject", lang) + f": {a.get('tag')}")
        elif t == "redirect":
            out.append(tr("Change recipient", lang) + f": {a.get('to')}")
        elif t == "route":
            out.append(tr("Deliver via", lang) + f": {a.get('host')}")
        elif t == "tag":
            out.append(tr("Tag", lang) + f": {a.get('tag')}")
        elif t == "quarantine":
            out.append(tr("Quarantine", lang) + ": " + tr(QKIND_LABELS.get(a.get("kind"), "?"), lang))
        elif t == "remove_attachments":
            out.append(tr("Remove attachments", lang)
                       + (" " + tr("(original kept in quarantine)", lang)
                          if a.get("quarantine", True) else ""))
        elif t == "header":
            out.append(tr("Add header", lang) + f": {a.get('field')}: {a.get('value')}")
        elif t == "notify":
            out.append(tr("Notify", lang) + ": " + _target(a.get("to", ""), lang))
        elif t == "bcc":
            out.append(tr("Send a copy to", lang) + f": {a.get('to')}")
        else:
            out.append(tr("Other action", lang))
    return out


def _target(to: str, lang: str) -> str:
    return {"__SENDER__": tr("The sender", lang), "__ADMIN__": tr("The administrator", lang),
            "__RCPT__": tr("Each recipient", lang)}.get(to, to)


def _action_objects(session) -> dict[str, dict[str, Any]]:
    out = {}
    for g in session.scalars(select(ObjectGroup).where(ObjectGroup.kind == actions.KIND)):
        if g.items:
            out[g.name] = actions.describe(g.items[0].type, g.items[0].value)
    return out


def action_label(name: Any, objects: dict[str, dict[str, Any]], lang: str) -> str:
    """A built-in action by its label, an action object by its name and what it does."""
    if isinstance(name, dict):
        return describe_actions([name], lang)[0]
    if name in actions.BUILTIN:
        return tr(actions.BUILTIN[name][1], lang)
    if name in objects:
        return f"{name} — {describe_actions([objects[name]], lang)[0]}"
    return str(name)


def rule_view(r: Rule, objects: dict[str, dict[str, Any]], lang: str) -> dict[str, Any]:
    body = r.body or {}
    return {"id": r.id, "name": r.name, "direction": r.direction, "priority": r.priority,
            "enabled": r.enabled,
            "version": r.version, **{f: body.get(f) or [] for f in ("from", "to", "what", "when")},
            "actions": [action_label(a, objects, lang) for a in body.get("actions") or []]}


def _detail(session, r: Rule, objects: dict[str, dict[str, Any]], lang: str) -> dict[str, Any]:
    """The blocks of the chosen rule: what it has, and what can still be added."""
    from gw.web.pages_objects import describe

    groups = {g.name: g for g in session.scalars(select(ObjectGroup).order_by(ObjectGroup.name))}
    body = r.body or {}
    blocks = []
    has_final = any(_is_final(a, objects) for a in body.get("actions") or [])
    for field, kind, title in BLOCKS:
        have = body.get(field) or []
        if field == "actions":
            rows = [{"name": a if isinstance(a, str) else "", "text": action_label(a, objects, lang),
                     "final": _is_final(a, objects),
                     "builtin": not isinstance(a, str) or a in actions.BUILTIN}
                    for a in have]
            pool = [(n, tr(lbl, lang), "final") for n, (_d, lbl) in actions.BUILTIN.items() if not has_final]
            pool += [(n, action_label(n, objects, lang), "object") for n in sorted(objects)]
        else:
            rows = [{"name": n, "text": "; ".join(describe(i.type, i.value, lang) for i in groups[n].items)
                     if n in groups else "", "final": False} for n in have]
            pool = [(n, n, "") for n, g in groups.items() if g.kind == kind]
        blocks.append({"field": field, "kind": kind, "title": tr(title, lang), "rows": rows,
                       "any": tr(ANY_LABELS[field], lang) if field in ANY_LABELS else "",
                       "pool": [(n, label, grp) for n, label, grp in pool if n not in have]})
    versions = [{"version": v.version, "at": v.at, "actor": labels.actor(v.actor, lang)}
                for v in session.scalars(select(RuleVersion).where(RuleVersion.rule_id == r.id)
                                         .order_by(RuleVersion.version.desc()).limit(10))]
    return {"rule": rule_view(r, objects, lang), "blocks": blocks, "versions": versions}


def _is_final(a: Any, objects: dict[str, dict[str, Any]]) -> bool:
    if isinstance(a, dict):
        return a.get("type") in FINAL
    return a in actions.BUILTIN


def _page(request: Request, p, rule_id: int | None = None, status: int = 200, error: str = "",
          preview=None, preview_text: str = "", open_new: bool = False):
    with web(request).factory() as session:
        objects = _action_objects(session)
        rows = [rule_view(r, objects, p.language) for r in edit.ordered(session)]
        chosen = session.get(Rule, rule_id) if rule_id else None
        detail = _detail(session, chosen, objects, p.language) if chosen is not None else None
    return render(request, "rules.html", p, tr("Mail Filter", p.language), status=status, rules=rows,
                  detail=detail, chosen=rule_id if detail else None, editable=p.can("edit_rules"),
                  any_value=ANY, error=error, preview=preview, preview_text=preview_text, open_new=open_new)


@router.get("/rules")
def rules_page(request: Request, id: int | None = None, new: int = 0):  # noqa: A002 — the page's query
    p = need(request, "view_rules")
    return _page(request, p, id, open_new=bool(new) and p.can("edit_rules"))


@router.get("/rules/new")
def rule_new(request: Request):
    need(request, "edit_rules")
    return back("/rules?new=1")


@router.get("/rules/{rule_id}")
def rule_page(request: Request, rule_id: int):
    need(request, "view_rules")
    return back(f"/rules?id={rule_id}")


@router.post("/rules")
async def rules_action(request: Request):
    p = need(request, "edit_rules")
    data = await form(request, p)
    rid = int(data["id"]) if str(data.get("id", "")).isdigit() else None
    with web(request).factory() as session:
        try:
            act = data.get("action")
            if act == "order":
                ids = data.get("order[]", [])
                ids = [ids] if isinstance(ids, str) else list(ids)
                edit.reorder(session, [int(x) for x in ids], actor(p))
                return back(f"/rules?id={rid}" if rid else "/rules", "saved")
            if act == "create":
                row = edit.create_rule(session, str(data.get("name", "")), str(data.get("direction", "in")),
                                       actor(p))
                return back(f"/rules?id={row.id}", "added")
            if rid is None:
                raise RuleError("no such rule")
            if act == "toggle":
                edit.set_enabled(session, rid, data.get("enabled") == "1", actor(p))
                return back(f"/rules?id={rid}", "saved")
            if act == "delete":
                edit.delete_rule(session, rid, actor(p))
                return back("/rules", "deleted")
            if act == "props":
                edit.set_props(session, rid, str(data.get("name", "")), str(data.get("direction", "")),
                               data.get("enabled") == "1", actor(p))
                return back(f"/rules?id={rid}", "saved")
            if act == "add" and data.get("name") == ANY:
                before = session.get(Rule, rid)
                version = before.version if before is not None else 0
                row = edit.clear_block(session, rid, str(data.get("field", "")), actor(p))
                return back(f"/rules?id={rid}", "saved" if row.version != version else None)
            if act in ("add", "remove"):
                edit.set_ref(session, rid, str(data.get("field", "")), str(data.get("name", "")),
                             act == "add", actor(p))
                return back(f"/rules?id={rid}", "saved")
            raise RuleError("unknown request")
        except (RuleError, ValueError, KeyError) as exc:
            session.rollback()
            err = labels.error(exc, p.language)
    return _page(request, p, rid, status=400, error=err)


@router.get("/rules-export.yaml")
def rules_export(request: Request):
    need(request, "view_rules")
    with web(request).factory() as session:
        text = store.export_rules(session)
    return PlainTextResponse(text, media_type="application/yaml",
                             headers={"Content-Disposition": 'attachment; filename="mkmg-rules.yaml"'})


@router.post("/rules-import")
async def rules_import(request: Request):
    p = need(request, "edit_rules")
    data = await form(request, p)
    upload = data.get("file")
    text = ((await upload.read()).decode("utf-8", "replace") if hasattr(upload, "read")
            else str(data.get("text", "")))
    apply = data.get("apply") == "1"
    with web(request).factory() as session:
        try:
            rep = store.import_rules(session, text, actor(p), apply=apply)
        except RuleError as exc:
            return _page(request, p, status=400, error=labels.error(exc, p.language))
    if apply:
        return back("/rules", "imported")
    return _page(request, p, preview=rep, preview_text=text)
