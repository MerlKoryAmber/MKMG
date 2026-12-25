"""Action objects (ADR-0019): a rule names its actions; the names resolve to action descriptions.

* built-in final actions live here, never in the database (they cannot be changed, deleted or replaced by
  an import);
* the other actions are object groups of kind ``action`` with one item: ``(type, parameters)``;
* an old rule (and an old YAML file) holds the descriptions themselves: ``to_objects`` turns them into names
  and objects. The same code serves the database migration 0008 and the YAML import.
"""

from __future__ import annotations

import json
import re
from typing import Any

from gw.i18n import N_

KIND = "action"
# name → (description of the action, console label msgid)
BUILTIN: dict[str, tuple[dict[str, Any], str]] = {
    "accept": ({"type": "accept"}, N_("Accept (deliver)")),
    "block": ({"type": "block"}, N_("Block")),
    "bounce": ({"type": "bounce"}, N_("Bounce (report to the sender)")),
    "drop": ({"type": "drop"}, N_("Drop (no report)")),
    "quarantine": ({"type": "quarantine"}, N_("Quarantine")),
}
# before 25.12.2026 a rule chose the kind of quarantine: rules, YAML files and backups with these still load
OLD_NAMES = dict.fromkeys(("quarantine-spam", "quarantine-virus", "quarantine-attachment"), "quarantine")
_SLUG = re.compile(r"[^a-z0-9]+")


def describe(type_: str, value: Any) -> dict[str, Any]:
    """The action description of an action object's item."""
    return {"type": type_, **(value if isinstance(value, dict) else {})}


def canonical(a: dict[str, Any]) -> str:
    return json.dumps(a, sort_keys=True, ensure_ascii=False)


def builtin_name(a: dict[str, Any]) -> str | None:
    c = canonical(a)
    return next((n for n, (d, _l) in BUILTIN.items() if canonical(d) == c), None)


def suggested_name(a: dict[str, Any]) -> str:
    """A readable name from the type and the main value, e.g. ``subject-tag-spam``, ``copy-to-archive``."""
    t = a.get("type", "action")
    main = {"header": a.get("field"), "header_remove": a.get("field"), "subject_tag": a.get("tag"),
            "redirect": a.get("to"), "route": a.get("host"), "notify": a.get("to"), "bcc": a.get("to"),
            "tag": a.get("tag"), "add_points": str(a.get("points")).replace("-", "minus-")}.get(t, "")
    head = {"header": "add-header", "header_remove": "remove-header", "subject_tag": "subject-tag",
            "remove_attachments": "remove-attachments", "redirect": "redirect-to", "route": "deliver-via",
            "notify": "notify", "bcc": "copy-to", "tag": "tag", "disclaimer": "add-disclaimer",
            "add_points": "add-points"}.get(t, t)
    main = str(main or "").split("@")[0].strip("_").lower()
    return (_SLUG.sub("-", f"{head}-{main}").strip("-") or head)[:100]


def to_objects(actions: list[Any], objects: dict[str, dict[str, Any]],
               taken: set[str] | frozenset[str] = frozenset()) -> list[str]:
    """Names for a rule's actions. ``objects`` (name → description) gets the new action objects; an object
    with the same description is reused. A name taken by a built-in action, an action object or any other
    group (``taken``: who / what / when groups share the names) gets a number."""
    from gw.rules.engine import RuleError

    names = []
    by_content = {canonical(d): n for n, d in objects.items()}
    for a in actions:
        if isinstance(a, str):
            names.append(OLD_NAMES.get(a, a))
            continue
        if not isinstance(a, dict):
            raise RuleError(f"unknown action {a!r}", N_("Unknown action type"))
        a = dict(a)
        if a.get("type") == "quarantine":
            a.pop("kind", None)
        built = builtin_name(a)
        if built:
            names.append(built)
            continue
        from gw.rules.engine import FINAL

        if a.get("type") in FINAL:  # a final action with something unknown in it
            names.append(a)
            continue
        c = canonical(a)
        if c not in by_content:
            base = name = suggested_name(a)
            n = 2
            while name in objects or name in BUILTIN or name in taken:
                name = f"{base}-{n}"
                n += 1
            objects[name] = a
            by_content[c] = name
        names.append(by_content[c])
    return names


def resolve(actions: list[Any], objects: dict[str, dict[str, Any]], rule: str) -> list[dict[str, Any]]:
    """Descriptions for the engine; an old description is taken as it is."""
    from gw.rules.engine import RuleError

    out = []
    for a in actions or []:
        a = OLD_NAMES.get(a, a) if isinstance(a, str) else a
        if isinstance(a, dict):
            out.append(a)
        elif a in BUILTIN:
            out.append(dict(BUILTIN[a][0]))
        elif a in objects:
            out.append(dict(objects[a]))
        else:
            raise RuleError(f"{rule}: unknown action object {a!r}", N_("Unknown action object {name}"),
                            name=a)
    return out
