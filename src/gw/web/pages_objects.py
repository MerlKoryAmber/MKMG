"""Mail Filter → Action / Who / What / When Objects (the other gateway model; groups of items, OR inside a group)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from fastapi import APIRouter, Request
from sqlalchemy import select

from gw.db.models_rules import ObjectGroup
from gw.i18n import LANGUAGES, N_, tr
from gw.rules import edit, objects
from gw.rules.engine import RuleError
from gw.web import labels
from gw.web.core import actor, back, form, need, render, web
from gw.web.starter_texts import DESCRIPTIONS

router = APIRouter()
KINDS = {"who": "Who Objects", "what": "What Objects", "when": "When Objects"}
TYPE_LABELS = {
    "email": "Email address",
    "domain": "Domain",
    "regex": "Regular expression (whole address)",
    "network": "IP network (senders only)",
    "ad_user": "AD user",
    "ad_group": "AD group",
    "ad_known": "Address is in AD",
    "ad_unknown": "Address is not in AD",
    "spam_score": "Spam score at least",
    "virus": "Virus found",
    "av_partial": "Antivirus could not check everything",
    "mime": "MIME structure",
    "spf": "SPF result",
    "dkim": "DKIM result",
    "dmarc": "DMARC result",
    "header": "Header matches",
    "content_type": "Attachment content type",
    "filename": "Attachment file name",
    "dangerous_attachment": "Dangerous attachment (extension list in settings)",
    "archive_filename": "File in an archive, by name",
    "archive_dangerous": "Dangerous file in an archive (extension list in settings)",
    "archive_encrypted": "Archive with a password",
    "archive_partial": "Archive not checked in full",
    "macros": "Document with macros",
    "macros_unseen": "Document not checked for macros",
    "external": "Outside our domains",
    "internal": "In our domains",
    "size_over": "Message larger than",
    "model_score": "Model probability of spam at least",
    "dnsbl_score": "Blocklist score at least",
    "kam_score": "KAM score at least",
    "timeframe": "Time frame",
}
# how many objects of a group, or groups of a block, must match: the wording of the other gateway (ADR-0034)
MODE_LABELS = {
    "any": N_("Any must match"),
    "all": N_("All must match"),
    "not_all": N_("At least one must not match"),
    "none": N_("None must match"),
}
RESULTS = {
    "mime": ("broken", "defects", "ok"),
    "spf": ("pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"),
    "dkim": ("pass", "fail", "none"),
}
SCORE_SETTINGS = ("spam.threshold_low", "spam.threshold_mid", "spam.threshold_high")
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
ACTIONS = (
    ("accept", "Accept (deliver)", "Final. Delivers the message to this recipient."),
    (
        "block",
        "Block",
        "Final. The recipient does not get the message; a non-delivery report only if the setting "
        '"Notify sender on block" is on.',
    ),
    (
        "quarantine",
        "Quarantine",
        "Final. Keeps the message, encrypted, in the quarantine; with a virus found, "
        "in the virus quarantine.",
    ),
    (
        "remove_attachments",
        "Remove attachments",
        "Change. Removes the attachments the rule's What groups select and "
        "adds a notice; the original can be kept in the quarantine.",
    ),
    (
        "bounce",
        "Bounce (report to the sender)",
        "Final. The recipient does not get the message; the sender always gets a non-delivery report.",
    ),
    ("drop", "Drop (no report)", "Final. The message is deleted for this recipient; nobody is told."),
    ("header", "Add header", "Change. Adds or replaces a header (field and value)."),
    (
        "header_remove",
        "Remove header",
        "Change. Removes every header with this name (not From, To, Cc, Date, Message-ID, MIME, Content-*).",
    ),
    ("subject_tag", "Tag the subject", "Change. Puts a tag such as [SPAM] before or after the subject."),
    ("redirect", "Change recipient", "Change. Delivers the message to another address instead."),
    (
        "route",
        "Deliver via",
        "Change. Delivers through a host from Mail Proxy → Transports → Delivery hosts instead of the usual "
        "next hop.",
    ),
    ("disclaimer", "Disclaimer", "Change. Adds a text at the end of the message (plain and HTML); signed or "
     "encrypted messages are not changed."),
    ("notify", "Notify", "Sends a notice to the sender, the administrator, each recipient or an address."),
    ("bcc", "Send a copy to", "Sends a copy of the message to an address; the decision does not change."),
    ("tag", "Tag", "Marks the message: its card in the Tracking Center shows the tag, "
                   "a click on it lists the messages with the same tag."),
    ("add_points", "Add points", "Changes the spam score for the rules below this one, inbound mail only. "
     "Works without SpamAssassin too: then the score starts from zero."),
)


def describe(type_: str, value: Any, lang: str) -> str:
    label = tr(TYPE_LABELS.get(type_, type_), lang)
    if type_ in objects.WHO_WITHOUT_VALUE:
        return label
    if type_ == "size_over":
        return f"{label} {(value or {}).get('mb')} {tr('MB', lang)}"
    if type_ in ("model_score", "kam_score"):
        return f"{label} {(value or {}).get('min')}"
    if type_ in objects.WHO_TYPES:
        return f"{label}: {value}"
    if type_ in ("spam_score", "dnsbl_score"):
        if isinstance(value, dict) and "setting" in value:
            return f"{label}: {labels.setting(value['setting'], lang)}"
        return f"{label}: {(value or {}).get('min')}"
    if type_ in RESULTS:
        return f"{label}: {labels.result(str((value or {}).get('result')), lang)}"
    if type_ == "dmarc":
        names = [labels.result(str(r), lang) for r in (value or {}).get("results") or []]
        return f"{label}: {'; '.join(names)}"
    if type_ == "header":
        return f"{label}: {(value or {}).get('field')} ~ {(value or {}).get('regex')}"
    if type_ in ("content_type", "filename", "archive_filename"):
        return f"{label}: {(value or {}).get('regex')}"
    if type_ == "timeframe":
        v = value or {}
        days = ", ".join(tr(DAYS[d - 1], lang) for d in (v.get("days") or range(1, 8)))
        return f"{days} {v.get('start', '00:00')}–{v.get('end', '24:00')}"
    return label


def modes(lang: str) -> list[tuple[str, str]]:
    return [(m, tr(label, lang)) for m, label in MODE_LABELS.items()]


def summary(g: ObjectGroup, lang: str) -> str:
    """The objects of a group in one line, its mode first when it is not the usual one."""
    text = "; ".join(describe(i.type, i.value, lang) for i in g.items)
    return text if g.mode == "any" else f"{tr(MODE_LABELS[g.mode], lang)}: {text}"


def _readable(text: str, lang: str) -> str:
    """Descriptions of the starter set name settings by key: the console shows their labels."""
    if text in DESCRIPTIONS:
        return tr(text, lang)

    def label(m: re.Match) -> str:
        name = labels.setting(m[0], lang)
        return f'"{name}"' if name != m[0] else m[0]

    return re.sub(r"\b[a-z]+\.[a-z_]+\b", label, text)


def _groups(session, kind: str, lang: str) -> list[dict[str, Any]]:
    out = []
    for g in session.scalars(select(ObjectGroup).where(ObjectGroup.kind == kind).order_by(ObjectGroup.name)):
        out.append(
            {
                "id": g.id,
                "name": g.name,
                "description": _readable(g.description or "", lang),
                "objects": [describe(i.type, i.value, lang) for i in g.items],
                "mode": "" if g.mode == "any" else tr(MODE_LABELS[g.mode], lang),
                "used_by": edit.rules_using(session, g.name),
            }
        )
    return out


@router.get("/objects/{kind}")
def objects_page(request: Request, kind: str):
    p = need(request, "view_rules")
    if kind not in KINDS:
        return back("/rules")
    with web(request).factory() as session:
        rows = _groups(session, kind, p.language)
    return render(
        request,
        "objects.html",
        p,
        tr(KINDS[kind], p.language),
        kind=kind,
        rows=rows,
        editable=p.can("edit_rules"),
    )


@router.post("/objects/{kind}")
async def objects_add(request: Request, kind: str):
    p = need(request, "edit_rules")
    data = await form(request, p)
    if kind not in KINDS:
        return back("/rules")
    with web(request).factory() as session:
        try:
            if data.get("action") == "delete":
                edit.delete_group(session, int(data["id"]), actor(p))
                return back(f"/objects/{kind}", "deleted")
            g = edit.save_group(
                session,
                {
                    "name": str(data.get("name", "")).strip(),
                    "kind": kind,
                    "description": str(data.get("description", "")),
                    "items": [],
                },
                actor(p),
            )
            return back(f"/objects/{kind}/{g.id}", "added")
        except (RuleError, ValueError, KeyError) as exc:
            rows = _groups(session, kind, p.language)
            return render(
                request,
                "objects.html",
                p,
                tr(KINDS[kind], p.language),
                status=400,
                kind=kind,
                rows=rows,
                editable=True,
                error=labels.error(exc, p.language),
            )


def _group_view(request: Request, p, g: ObjectGroup, error: str = "", status: int = 200, typed=None):
    items = [{"type": i.type, "text": describe(i.type, i.value, p.language)} for i in g.items]
    with web(request).factory() as session:
        used = edit.rules_using(session, g.name)
    types = [(t, tr(TYPE_LABELS[t], p.language)) for t in objects.TYPES[g.kind]]
    return render(
        request,
        "group_edit.html",
        p,
        g.name,
        status=status,
        g=g,
        description=_readable(g.description or "", p.language),
        items=items,
        used=used,
        types=types,
        results=RESULTS,
        dmarc_results=objects.DMARC_RESULTS,
        score_settings=SCORE_SETTINGS,
        days=DAYS,
        modes=modes(p.language),
        editable=p.can("edit_rules"),
        kind_label=tr(KINDS[g.kind], p.language),
        error="" if typed else error,
        item_error=error if typed else "",
        typed={k: v for k, v in (typed or {}).items() if isinstance(v, str) or k in ("days[]", "dmarc[]")},
    )


@router.get("/objects/{kind}/{group_id}")
def group_page(request: Request, kind: str, group_id: int):
    p = need(request, "view_rules")
    with web(request).factory() as session:
        g = session.get(ObjectGroup, group_id)
        if g is None or g.kind != kind:
            return back(f"/objects/{kind}" if kind in KINDS else "/rules")
        g.items  # noqa: B018 — load before the session closes
    return _group_view(request, p, g)


def item_from_form(kind: str, data: dict[str, Any]) -> dict[str, Any]:
    t = data.get("type", "")
    if t not in objects.TYPES.get(kind, ()):
        raise RuleError("choose an object type")
    if t in objects.WHO_WITHOUT_VALUE:
        return {"type": t, "value": None}
    if kind == "who":
        value = str(data.get("value", "")).strip()
        if t == "email" and not re.fullmatch(r"[^@\s]+@[^@\s]+", value):
            raise RuleError(
                "An address has the form user@example.org; for a whole domain choose the type Domain")
        if t == "domain" and not re.fullmatch(r"(\*\.)?[^@\s*.]+(\.[^@\s*.]+)*", value):
            raise RuleError("A domain is written without @ and spaces: example.org or *.example.org")
        if t == "network":
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise RuleError(
                    "A network is an IP address or a range, for example 10.0.0.5 or 10.0.0.0/8") from exc
        return {"type": t, "value": value}
    if kind == "when":
        days = data.get("days[]", [])
        days = [int(d) for d in ([days] if isinstance(days, str) else days) if str(d).isdigit()]
        return {
            "type": t,
            "value": {
                "days": sorted(set(days)) or [1, 2, 3, 4, 5, 6, 7],
                "start": data.get("start") or "00:00",
                "end": data.get("end") or "24:00",
            },
        }
    if t in (*objects.WITHOUT_VALUE, *objects.DANGEROUS):
        return {"type": t, "value": None}
    if t == "size_over":
        try:
            return {"type": t, "value": {"mb": float(str(data.get("mb", "")).replace(",", "."))}}
        except ValueError as exc:
            raise RuleError("size: a number of megabytes") from exc
    if t == "model_score":
        try:
            low = float(str(data.get("model_min", "")).replace(",", "."))
        except ValueError as exc:
            raise RuleError("model probability: a number from 0 to 1") from exc
        if not 0 <= low <= 1:
            raise RuleError("model probability: a number from 0 to 1")
        return {"type": t, "value": {"min": low}}
    if t == "kam_score":
        try:
            low = float(str(data.get("kam_min", "")).replace(",", "."))
            if not -1000 <= low <= 1000:
                raise ValueError(low)
            return {"type": t, "value": {"min": low}}
        except ValueError as exc:
            raise RuleError("KAM score: a number") from exc
    if t == "dnsbl_score":
        if data.get("dnsbl_setting") == "dnsbl.mark_threshold":
            return {"type": t, "value": {"setting": "dnsbl.mark_threshold"}}
        try:
            return {"type": t, "value": {"min": int(str(data.get("dnsbl_min", "")).strip())}}
        except ValueError as exc:
            raise RuleError("blocklist score: a whole number or the threshold setting") from exc
    if t == "spam_score":
        if data.get("score_setting") in SCORE_SETTINGS:
            return {"type": t, "value": {"setting": data["score_setting"]}}
        try:
            return {"type": t, "value": {"min": float(str(data.get("score_min", "")).replace(",", "."))}}
        except ValueError as exc:
            raise RuleError("spam score: a number or a threshold setting") from exc
    if t == "dmarc":
        got = data.get("dmarc[]", [])
        got = [got] if isinstance(got, str) else got
        picked = [r for r in objects.DMARC_RESULTS if r in got]
        if not picked:
            raise RuleError("choose at least one DMARC result")
        return {"type": t, "value": {"results": picked}}
    if t in RESULTS:
        res = data.get("result")
        if isinstance(res, list):  # without the page script every result list is posted
            res = next((r for r in res if r in RESULTS[t]), None)
        if res not in RESULTS[t]:
            raise RuleError("choose a result")
        return {"type": t, "value": {"result": res}}
    if t == "header":
        return {
            "type": t,
            "value": {"field": str(data.get("field", "")).strip(), "regex": str(data.get("regex", ""))},
        }
    return {"type": t, "value": {"regex": str(data.get("regex", ""))}}


@router.post("/objects/{kind}/{group_id}")
async def group_save(request: Request, kind: str, group_id: int):
    p = need(request, "edit_rules")
    data = await form(request, p)
    with web(request).factory() as session:
        g = session.get(ObjectGroup, group_id)
        if g is None or g.kind != kind:
            return back("/rules")
        current = {
            "name": g.name,
            "kind": g.kind,
            "description": g.description,
            "items": [{"type": i.type, "value": i.value} for i in g.items],
            "mode": g.mode,
        }
        try:
            action = data.get("action")
            if action == "add_item":
                current["items"].append(item_from_form(kind, data))
            elif action == "del_item":
                del current["items"][int(data["index"])]
            else:
                current["name"] = str(data.get("name", "")).strip()
                text = str(data.get("description", ""))
                shown = {_readable(g.description or "", x) for x in LANGUAGES}
                if text not in shown:  # as shown, in either language: nothing was typed
                    current["description"] = text
                current["mode"] = str(data.get("mode") or g.mode)
            edit.save_group(session, current, actor(p), group_id)
        except (RuleError, ValueError, KeyError, IndexError) as exc:
            session.rollback()
            g = session.get(ObjectGroup, group_id)
            g.items  # noqa: B018
            return _group_view(request, p, g, error=labels.error(exc, p.language), status=400,
                               typed=data if data.get("action") == "add_item" else None)
    return back(f"/objects/{kind}/{group_id}", "saved")
