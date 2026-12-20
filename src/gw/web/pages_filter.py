"""Mail Filter: the rule list and the rule editor.

Fields as in PLAN.md §5.1: Direction / From / To / What / When / Actions.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import select

from gw.db.models_rules import ObjectGroup, Rule
from gw.i18n import tr
from gw.rules import edit, store
from gw.rules.engine import QUARANTINE_KINDS, RuleError
from gw.web import labels
from gw.web.core import actor, back, form, need, render, web

router = APIRouter()
FINALS = ("none", "accept", "block", "bounce", "drop", "quarantine")
QKIND_LABELS = {"spam": "Spam", "virus": "Virus", "attachment": "Attachment"}


def groups_by_kind(session) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"who": [], "what": [], "when": []}
    for g in session.scalars(select(ObjectGroup).order_by(ObjectGroup.name)):
        out.setdefault(g.kind, []).append(g.name)
    return out


def describe_actions(actions: list[dict[str, Any]], lang: str) -> list[str]:
    out = []
    for a in actions:
        t = a.get("type")
        if t == "accept":
            out.append(tr("Accept (deliver)", lang))
        elif t == "block":
            out.append(tr("Block", lang))
        elif t == "bounce":
            out.append(tr("Bounce (report to the sender)", lang))
        elif t == "drop":
            out.append(tr("Drop (no report)", lang))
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
            out.append(
                tr("Quarantine", lang)
                + ": "
                + tr(QKIND_LABELS.get(a.get("kind"), "?"), lang)
            )
        elif t == "remove_attachments":
            out.append(
                tr("Remove attachments", lang)
                + (" " + tr("(original kept in quarantine)", lang) if a.get("quarantine", True) else "")
            )
        elif t == "header":
            out.append(tr("Add header", lang) + f": {a.get('field')}: {a.get('value')}")
        elif t == "disclaimer":
            out.append(tr("Disclaimer", lang))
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


def rule_view(r: Rule, lang: str) -> dict[str, Any]:
    body = r.body or {}
    return {
        "id": r.id,
        "name": r.name,
        "direction": r.direction,
        "priority": r.priority,
        "enabled": r.enabled,
        "version": r.version,
        "from": body.get("from") or [],
        "to": body.get("to") or [],
        "what": body.get("what") or [],
        "when": body.get("when") or [],
        "actions": describe_actions(body.get("actions") or [], lang),
    }


@router.get("/rules")
def rules_page(request: Request):
    p = need(request, "view_rules")
    with web(request).factory() as session:
        rows = [rule_view(r, p.language) for r in edit.ordered(session)]
    return render(
        request, "rules.html", p, tr("Mail Filter", p.language), rules=rows, editable=p.can("edit_rules")
    )


@router.post("/rules")
async def rules_action(request: Request):
    p = need(request, "edit_rules")
    data = await form(request, p)
    with web(request).factory() as session:
        try:
            if data.get("action") == "order":
                ids = data.get("order[]", [])
                ids = [ids] if isinstance(ids, str) else list(ids)
                edit.reorder(session, [int(x) for x in ids], actor(p))
                return back("/rules", "saved")
            if data.get("action") == "toggle":
                edit.set_enabled(session, int(data["id"]), data.get("enabled") == "1", actor(p))
                return back("/rules", "saved")
            if data.get("action") == "delete":
                edit.delete_rule(session, int(data["id"]), actor(p))
                return back("/rules", "deleted")
        except (RuleError, ValueError, KeyError) as exc:
            rows = [
                rule_view(r, p.language)
                for r in session.scalars(select(Rule).order_by(Rule.priority.desc(), Rule.name))
            ]
            return render(
                request,
                "rules.html",
                p,
                tr("Mail Filter", p.language),
                status=400,
                rules=rows,
                editable=True,
                error=labels.error(exc, p.language),
            )
    return back("/rules")


def _rule_form(r: Rule | None) -> dict[str, Any]:
    body = (r.body if r is not None else None) or {}
    actions = body.get("actions") or []
    final = next((a for a in actions if a.get("type") in FINALS), None)

    def one(kind: str) -> dict[str, Any]:
        return next((a for a in actions if a.get("type") == kind), None) or {}

    header = next((a for a in actions if a.get("type") == "header"), None)
    ra = next((a for a in actions if a.get("type") == "remove_attachments"), None)
    disc = next((a for a in actions if a.get("type") == "disclaimer"), None)
    notify = [str(a.get("to", "")) for a in actions if a.get("type") == "notify"]
    bcc = next((a for a in actions if a.get("type") == "bcc"), None)
    return {
        "id": r.id if r else None,
        "name": r.name if r else "",
        "direction": r.direction if r else "in",
        "priority": r.priority if r else 50,
        "enabled": r.enabled if r else True,
        "from": body.get("from") or [],
        "to": body.get("to") or [],
        "what": body.get("what") or [],
        "when": body.get("when") or [],
        "final": final["type"] if final else "none",
        "qkind": (final or {}).get("kind", "spam"),
        "remove": ra is not None,
        "remove_quarantine": bool(ra.get("quarantine", True)) if ra else True,
        "header_field": (header or {}).get("field", ""),
        "header_value": (header or {}).get("value", ""),
        "disclaimer_text": (disc or {}).get("text", ""),
        "disclaimer_separator": bool((disc or {}).get("separator", True)),
        "notify_sender": "__SENDER__" in notify,
        "notify_admin": "__ADMIN__" in notify,
        "notify_rcpt": "__RCPT__" in notify,
        "notify_address": next((n for n in notify if n not in ("__SENDER__", "__ADMIN__", "__RCPT__")), ""),
        "subject_tag": one("subject_tag").get("tag", ""),
        "subject_position": one("subject_tag").get("position", "prefix"),
        "header_remove": one("header_remove").get("field", ""),
        "redirect_to": one("redirect").get("to", ""),
        "route_host": one("route").get("host", ""),
        "tag": one("tag").get("tag", ""),
        "bcc_address": (bcc or {}).get("to", ""),
        "bcc_original": bool((bcc or {}).get("original", True)),
        "version": r.version if r else 0,
    }


def _names(data: dict[str, Any], key: str) -> list[str]:
    v = data.get(key + "[]", [])
    return [v] if isinstance(v, str) else list(v)


class _Typed:
    """What was posted, shaped as a rule, so a refused form shows it again (nothing typed is lost)."""

    def __init__(self, data: dict[str, Any], rule_id: int | None, version: int) -> None:
        self.id, self.version = rule_id, version
        self.name = str(data.get("name", "")).strip()
        self.direction = data.get("direction") or "in"
        self.priority = str(data.get("priority", ""))
        self.enabled = data.get("enabled") == "1"
        self.body = {f: _names(data, f) for f in ("from", "to", "what", "when")}
        self.body["actions"] = _actions(data, strict=False)


def parse_rule(data: dict[str, Any]) -> dict[str, Any]:
    def names(key: str) -> list[str]:
        return _names(data, key)

    actions = _actions(data)
    raw = str(data.get("priority", "")).strip()  # not in the form any more: the place comes from the list
    try:
        priority = int(raw) if raw else 0
    except ValueError as exc:
        raise RuleError("priority must be a number 0..100") from exc
    if not 0 <= priority <= 100:
        raise RuleError("priority must be a number 0..100")
    return {
        "name": str(data.get("name", "")).strip(),
        "direction": data.get("direction"),
        "priority": priority,
        "enabled": data.get("enabled") == "1",
        "from": names("from"),
        "to": names("to"),
        "what": names("what"),
        "when": names("when"),
        "actions": actions,
    }


def _actions(data: dict[str, Any], strict: bool = True) -> list[dict[str, Any]]:
    actions: list[dict[str, Any]] = []
    if str(data.get("header_field", "")).strip():
        actions.append(
            {
                "type": "header",
                "field": str(data["header_field"]).strip(),
                "value": str(data.get("header_value", "")),
            }
        )
    if str(data.get("header_remove", "")).strip():
        actions.append({"type": "header_remove", "field": str(data["header_remove"]).strip()})
    if str(data.get("subject_tag", "")).strip():
        actions.append({"type": "subject_tag", "tag": str(data["subject_tag"]).strip(),
                        "position": "suffix" if data.get("subject_position") == "suffix" else "prefix"})
    if data.get("remove") == "1":
        actions.append({"type": "remove_attachments", "quarantine": data.get("remove_quarantine") == "1"})
    text = str(data.get("disclaimer_text", "")).strip()
    if text:
        actions.append({"type": "disclaimer", "text": text,
                        "separator": data.get("disclaimer_separator") == "1"})
    if str(data.get("redirect_to", "")).strip():
        actions.append({"type": "redirect", "to": str(data["redirect_to"]).strip()})
    if str(data.get("route_host", "")).strip():
        actions.append({"type": "route", "host": str(data["route_host"]).strip()})
    targets = (("notify_sender", "__SENDER__"), ("notify_admin", "__ADMIN__"), ("notify_rcpt", "__RCPT__"))
    for flag, to in targets:
        if data.get(flag) == "1":
            actions.append({"type": "notify", "to": to})
    if str(data.get("notify_address", "")).strip():
        actions.append({"type": "notify", "to": str(data["notify_address"]).strip()})
    if str(data.get("bcc_address", "")).strip():
        actions.append({"type": "bcc", "to": str(data["bcc_address"]).strip(),
                        "original": data.get("bcc_original") == "1"})
    if str(data.get("tag", "")).strip():
        actions.append({"type": "tag", "tag": str(data["tag"]).strip()})
    final = data.get("final", "none")
    if final not in FINALS:
        if strict:
            raise RuleError("unknown final action")
        final = "none"
    if final == "quarantine":
        kind = data.get("qkind")
        if kind not in QUARANTINE_KINDS:
            if strict:
                raise RuleError("quarantine needs a kind")
            kind = "spam"
        actions.append({"type": "quarantine", "kind": kind})
    elif final != "none":
        actions.append({"type": final})
    return actions


def _editor(
    request: Request,
    p,
    r: Rule | None,
    values: dict[str, Any] | None = None,
    error: str = "",
    status: int = 200,
):
    with web(request).factory() as session:
        groups = groups_by_kind(session)
        from gw.mail.dispatch import delivery_hosts
        from gw.settings import SettingsService

        hosts = sorted(delivery_hosts(SettingsService(session).get("mail.delivery_hosts")))
        versions = []
        if r is not None:
            from gw.db.models_rules import RuleVersion

            versions = list(
                session.scalars(
                    select(RuleVersion)
                    .where(RuleVersion.rule_id == r.id)
                    .order_by(RuleVersion.version.desc())
                    .limit(20)
                )
            )
    title = tr("New rule", p.language) if r is None else r.name
    return render(
        request,
        "rule_edit.html",
        p,
        title,
        status=status,
        f=values or _rule_form(r),
        groups=groups,
        editable=p.can("edit_rules"),
        versions=versions,
        error=error,
        kinds=QUARANTINE_KINDS,
        hosts=hosts,
    )


@router.get("/rules/new")
def rule_new(request: Request):
    p = need(request, "edit_rules")
    return _editor(request, p, None)


@router.get("/rules/{rule_id}")
def rule_page(request: Request, rule_id: int):
    p = need(request, "view_rules")
    with web(request).factory() as session:
        r = session.get(Rule, rule_id)
    if r is None:
        return back("/rules")
    return _editor(request, p, r)


@router.post("/rules/save")
async def rule_save(request: Request):
    p = need(request, "edit_rules")
    data = await form(request, p)
    rule_id = int(data["id"]) if str(data.get("id", "")).isdigit() else None
    with web(request).factory() as session:
        current = session.get(Rule, rule_id) if rule_id else None
        try:
            parsed = parse_rule(data)
            if "priority" not in data or not str(data.get("priority", "")).strip():
                parsed["priority"] = current.priority if current is not None else 0
            row = edit.save_rule(session, parsed, actor(p), rule_id)
            if current is None:  # a new rule runs last until it is dragged up
                edit.reorder(session, [r.id for r in edit.ordered(session) if r.id != row.id] + [row.id],
                             actor(p), audit=False)
        except RuleError as exc:
            values = _rule_form(_Typed(data, rule_id, current.version if current else 0))
            return _editor(request, p, current, values, error=labels.error(exc, p.language), status=400)
    return back("/rules", "saved")


@router.get("/rules-export.yaml")
def rules_export(request: Request):
    need(request, "view_rules")
    with web(request).factory() as session:
        text = store.export_rules(session)
    return PlainTextResponse(
        text,
        media_type="application/yaml",
        headers={"Content-Disposition": 'attachment; filename="mkmg-rules.yaml"'},
    )


@router.post("/rules-import")
async def rules_import(request: Request):
    p = need(request, "edit_rules")
    data = await form(request, p)
    upload = data.get("file")
    text = (
        (await upload.read()).decode("utf-8", "replace")
        if hasattr(upload, "read")
        else str(data.get("text", ""))
    )
    apply = data.get("apply") == "1"
    with web(request).factory() as session:
        try:
            rep = store.import_rules(session, text, actor(p), apply=apply)
        except RuleError as exc:
            rows = [
                rule_view(r, p.language)
                for r in session.scalars(select(Rule).order_by(Rule.priority.desc(), Rule.name))
            ]
            return render(
                request,
                "rules.html",
                p,
                tr("Mail Filter", p.language),
                status=400,
                rules=rows,
                editable=True,
                error=labels.error(exc, p.language),
            )
        if apply:
            return back("/rules", "imported")
        rows = [
            rule_view(r, p.language)
            for r in session.scalars(select(Rule).order_by(Rule.priority.desc(), Rule.name))
        ]
    return render(
        request,
        "rules.html",
        p,
        tr("Mail Filter", p.language),
        rules=rows,
        editable=True,
        preview=rep,
        preview_text=text,
    )
