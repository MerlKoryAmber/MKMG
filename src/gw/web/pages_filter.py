"""Mail Filter (ADR-0019, 0051): the list of rules, the chosen rule in a box over it.

The rule is built from objects: From / To (Who), What, When and Action objects. What is changed on the page
waits for Save, which writes the whole rule at once; the order is changed by dragging.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import select

from gw.db.models_rules import ObjectGroup, Rule
from gw.i18n import N_, tr
from gw.rules import actions, edit, store
from gw.rules.engine import FINAL, SCORE, RuleError
from gw.rules.objects import AD_LIST_TYPES
from gw.web import labels
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
ANY = "*any*"  # a choice of a block's list: no objects, matches any
ANY_LABELS = {"from": N_("Any sender"), "to": N_("Any recipient"), "what": N_("Any content"),
              "when": N_("Any time")}
BLOCKS = (("from", "who", N_("From")), ("to", "who", N_("To")), ("what", "what", N_("What")),
          ("when", "when", N_("When")), ("actions", actions.KIND, N_("Action")))


def describe_actions(descs: list[dict[str, Any]], lang: str) -> list[str]:
    out = []
    for a in descs:
        t = a.get("type")
        simple = {"accept": "Accept (deliver)", "block": "Block", "bounce": "Bounce (report to the sender)",
                  "drop": "Drop (no report)", "quarantine": "Quarantine"}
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
        elif t == "add_points":
            out.append(tr("Add points", lang) + f": {float(a.get('points') or 0):+g}".replace("-", "−"))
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
    from gw.web.pages_objects import MODE_LABELS

    body = r.body or {}
    modes = body.get("modes") or {}

    def condition(field: str) -> str:
        names, mode = body.get(field) or [], modes.get(field, "any")
        text = ", ".join(names)
        return text if not names or mode == "any" else f"{tr(MODE_LABELS[mode], lang)}: {text}"

    return {"id": r.id, "name": r.name, "direction": r.direction, "priority": r.priority,
            "enabled": r.enabled, "conditions": [condition(f) for f in ANY_LABELS],
            "version": r.version, **{f: body.get(f) or [] for f in ("from", "to", "what", "when")},
            "actions": [action_label(a, objects, lang) for a in body.get("actions") or []],
            # in the list an action object goes by its name, what it does is in the tip
            "short_actions": [(a if isinstance(a, str) and a in objects and a not in actions.BUILTIN
                               else action_label(a, objects, lang), action_label(a, objects, lang))
                              for a in body.get("actions") or []]}


def _detail(session, r: Rule, objects: dict[str, dict[str, Any]], lang: str,
            draft: dict[str, Any] | None = None) -> dict[str, Any]:
    """The blocks of the chosen rule: every object that is in it or can be added. ``draft``: what was sent and
    not saved (an error or a question), shown instead of the saved rule."""
    from gw.web.pages_objects import modes, summary

    groups = {g.name: g for g in session.scalars(select(ObjectGroup).order_by(ObjectGroup.name))}
    body = draft if draft is not None else r.body or {}
    blocks = []
    for field, kind, title in BLOCKS:
        have = list(body.get(field) or [])
        if field == "actions":
            names = have + [n for n in (*actions.BUILTIN, *sorted(objects)) if n not in have]
            rows = [{"name": a if isinstance(a, str) else "", "label": action_label(a, objects, lang),
                     "text": (describe_actions([objects[a]], lang)[0] if isinstance(a, str) and a in objects
                              and a not in actions.BUILTIN else action_label(a, objects, lang)),
                     "final": _is_final(a, objects),
                     "builtin": not isinstance(a, str) or a in actions.BUILTIN, "on": a in have}
                    for a in names]
        else:
            names = [*have, *(n for n, g in groups.items() if g.kind == kind and n not in have)]
            text = {n: summary(g, lang) for n, g in groups.items()}
            rows = [{"name": n, "label": n, "text": text.get(n, ""), "final": False, "builtin": False,
                     "on": n in have} for n in names]
        blocks.append({"field": field, "kind": kind, "title": tr(title, lang), "rows": rows,
                       "count": len(have), "mode": (body.get("modes") or {}).get(field, "any"),
                       "modes": modes(lang) if field in ANY_LABELS else [],
                       "has_final": any(x["on"] and x["final"] for x in rows),
                       "any": tr(ANY_LABELS[field], lang) if field in ANY_LABELS else ""})
    form = {"name": r.name, "direction": r.direction, "enabled": r.enabled, "version": r.version,
            **(draft or {})}
    return {"rule": rule_view(r, objects, lang), "form": form, "blocks": blocks, "dirty": draft is not None,
            "late": _compared_above(session, r, body, objects, groups), **_ad(session, r, body, groups)}


def _compared_above(session, r: Rule, body: dict[str, Any], objects: dict[str, dict[str, Any]],
                    groups: dict[str, ObjectGroup]) -> list[str]:
    """Rules that compare the spam score before a rule with points runs: the points come too late for them."""
    if not any((a if isinstance(a, dict) else objects.get(a, {})).get("type") in SCORE
               for a in body.get("actions") or []):
        return []
    rows = edit.ordered(session)
    return [x.name for x in rows[:next(i for i, x in enumerate(rows) if x.id == r.id)]
            if x.enabled and x.direction != "out" and any(
                i.type == "spam_score" for n in (x.body or {}).get("what") or [] if n in groups
                for i in groups[n].items)]


def _ad(session, r: Rule, body: dict[str, Any], groups: dict[str, ObjectGroup]) -> dict[str, bool]:
    """What to say about a rule with the AD list: there is none yet; it refuses before taking the message."""
    names = [n for f in ("from", "to") for n in body.get(f) or [] if n in groups]
    if not any(i.type in AD_LIST_TYPES for n in names for i in groups[n].items):
        return {}
    receipt = False
    try:  # exactly as the filter sees it
        prepared = store.prepare_one(session, r.name, body.get("direction") or r.direction, body)
        receipt = prepared.refuses_on_receipt
    except RuleError:
        pass
    return {"no_ad_list": not store.DbDirectory(session, stale=True).list_ready(), "on_receipt": receipt}


def _is_final(a: Any, objects: dict[str, dict[str, Any]]) -> bool:
    if isinstance(a, dict):
        return a.get("type") in FINAL
    return a in actions.BUILTIN


def _page(request: Request, p, rule_id: int | None = None, status: int = 200, error: str = "",
          preview=None, preview_text: str = "", open_new: bool = False,
          draft: dict[str, Any] | None = None,
          ask: dict[str, str] | None = None, part: bool = False, last: int | None = None):
    with web(request).factory() as session:
        objects = _action_objects(session)
        rows = [rule_view(r, objects, p.language) for r in edit.ordered(session)]
        chosen = session.get(Rule, rule_id) if rule_id else None
        detail = _detail(session, chosen, objects, p.language, draft) if chosen is not None else None
    if part and rule_id and detail is None:
        status = 404  # deleted meanwhile: the script loads the whole page
    return render(request, "rule_detail.html" if part else "rules.html", p, tr("Mail Filter", p.language),
                  status=status, rules=rows,
                  detail=detail, chosen=rule_id if detail else None, editable=p.can("edit_rules"),
                  any_value=ANY, last=last, error="" if detail else error,
                  rule_error=error if detail else "", preview=preview, preview_text=preview_text,
                  open_new=open_new, ask=ask)


@router.get("/rules")
def rules_page(request: Request, id: int | None = None, new: int = 0, part: int = 0,  # noqa: A002 — the page's query
               last: int | None = None):
    p = need(request, "view_rules")
    return _page(request, p, id, open_new=bool(new) and p.can("edit_rules"), part=bool(part), last=last)


@router.get("/rules/new")
def rule_new(request: Request):
    need(request, "edit_rules")
    return back("/rules?new=1")


@router.get("/rules/{rule_id}")
def rule_page(request: Request, rule_id: int):
    need(request, "view_rules")
    return back(f"/rules?id={rule_id}")


def _question(wide: list[str], lang: str) -> dict[str, str]:
    if wide == ["all"]:
        text = tr("Every block is set to any: the rule will work on all mail of its direction. Continue?",
                  lang)
    else:
        text = tr("The rule is on. The blocks left without objects will mean: %(any)s. Continue?", lang) % {
            "any": ", ".join(tr(ANY_LABELS[f], lang) for f in wide)}
    return {"text": text, "token": ",".join(wide)}


@router.post("/rules")
async def rules_action(request: Request):
    p = need(request, "edit_rules")
    data = await form(request, p)
    rid = int(data["id"]) if str(data.get("id", "")).isdigit() else None
    draft = None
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
            if act == "delete":
                edit.delete_rule(session, rid, actor(p))
                return back("/rules", "deleted")
            if act == "save":
                row = session.get(Rule, rid)
                if row is None or not str(data.get("version", "")).isdigit():
                    raise RuleError("no such rule")
                new = edit.draft(row, str(data.get("name", "")), str(data.get("direction", "")),
                                 data.get("enabled") == "1",
                                 {f: [str(x) for x in data.get(f"{f}[]", [])] for f in edit.FIELDS},
                                 {f: str(data.get(f"mode_{f}") or "any") for f in ANY_LABELS})
                version = int(data["version"])
                draft = {**new, "version": version}
                wide = edit.widening(row, new)
                if wide and row.version == version and data.get("confirmed") != ",".join(wide):
                    edit.check(session, new, rid)  # an error first, the question after it
                    return _page(request, p, rid, status=409, draft=draft, ask=_question(wide, p.language))
                saved = edit.save_draft(session, rid, version, new, actor(p))
                # the box closes, the list shows which rule it was
                return back(f"/rules?last={rid}", "saved" if saved.version != version else None)
            raise RuleError("unknown request")
        except (RuleError, ValueError, KeyError) as exc:
            session.rollback()
            err = labels.error(exc, p.language)
            if act == "order":
                rid = None  # an error of the list, not of the rule that is open
    return _page(request, p, rid, status=400, error=err, draft=draft)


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
