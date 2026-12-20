"""Human labels for codes the console shows (audit actions, queue names), so no raw code reaches the user."""

from __future__ import annotations

import json

from gw.i18n import tr


def audit_action(code: str, lang: str) -> str:
    labels = {
        "rule.set": tr("Rule saved", lang),
        "rule.delete": tr("Rule deleted", lang),
        "group.set": tr("Object group saved", lang),
        "group.delete": tr("Object group deleted", lang),
        "setting.set": tr("Setting changed", lang),
        "user.add": tr("Console account added", lang),
        "user.set": tr("Console account changed", lang),
        "user.delete": tr("Console account deleted", lang),
        "user.locked": tr("Console account locked after failed sign-ins", lang),
        "login.dev": tr("Sign-in without a password (development mode)", lang),
        "userlist.welcome.add": tr("Added to a personal welcomelist", lang),
        "userlist.welcome.delete": tr("Removed from a personal welcomelist", lang),
        "userlist.block.add": tr("Added to a personal blocklist", lang),
        "userlist.block.delete": tr("Removed from a personal blocklist", lang),
        "release": tr("Released", lang),
        "delete": tr("Deleted", lang),
        "expire": tr("Expired", lang),
    }
    if code in labels:
        return labels[code]
    if code.startswith("root."):
        return tr("Server task", lang) + ": " + task(code[5:], lang)
    return code


def task(kind: str, lang: str) -> str:
    labels = {
        "apply": tr("Apply the configuration", lang),
        "queue-flush": tr("Flush the queue", lang),
        "queue-delete": tr("Delete queued messages", lang),
        "queue-hold": tr("Hold queued messages", lang),
        "queue-release": tr("Release held messages", lang),
        "queue-requeue": tr("Requeue messages", lang),
        "restart": tr("Restart a service", lang),
        "ad-secret": tr("Change the AD password", lang),
        "ad-sync": tr("Download the mailbox list from AD", lang),
        "certificate": tr("Install a certificate", lang),
    }
    return labels.get(kind, kind)


def queue(name: str, lang: str) -> str:
    labels = {
        "active": tr("Being delivered", lang),
        "deferred": tr("Deferred (will retry)", lang),
        "hold": tr("On hold", lang),
        "incoming": tr("Incoming", lang),
        "maildrop": tr("Local submission", lang),
    }
    return labels.get(name, name)


def setting(key: str, lang: str) -> str:
    from gw.settings.registry import REGISTRY

    d = REGISTRY.get(key)
    return tr(d.label, lang) if d else key


def result(code: str, lang: str) -> str:
    labels = {
        "broken": tr("broken (structure)", lang),
        "defects": tr("minor defects", lang),
        "ok": tr("correct", lang),
        "pass": tr("pass", lang),
        "fail": tr("fail", lang),
        "softfail": tr("soft fail", lang),
        "neutral": tr("neutral", lang),
        "none": tr("no record", lang),
        "temperror": tr("temporary error", lang),
        "permerror": tr("permanent error", lang),
    }
    return labels.get(code, code)


def setting_error(exc, lang: str) -> str:
    """Console text of a SettingError: translated, with field labels instead of setting keys."""
    if exc is None:
        return ""
    params = dict(getattr(exc, "params", {}))
    if "order" in params:
        params["order"] = " ≤ ".join(setting(k, lang) for k in params["order"])
    return tr(getattr(exc, "ui", "Invalid value"), lang).format(**params)


def error(exc: BaseException, lang: str) -> str:
    """Console text of a refusal: its msgid (``ui``/``params``) translated; a fixed message translated from
    the
    catalog; otherwise a translated lead-in and the technical detail (names of fields, values) as is."""
    ui = getattr(exc, "ui", None)
    if ui:
        return tr(ui, lang).format(**getattr(exc, "params", {}))
    text = str(exc)
    translated = tr(text, lang)
    if translated != text or lang == "en":
        return translated
    return f"{tr('Not saved', lang)}: {text}"


def actor(raw: str | None, lang: str) -> str:
    """Who did it, without internal prefixes: web:NAME → NAME, portal:ADDR → ADDR (portal)."""
    if not raw:
        return ""
    if raw.startswith("web:"):
        return raw[4:]
    if raw.startswith("portal:"):
        return f"{raw[7:]} ({tr('quarantine portal', lang)})"
    if raw.startswith("cli:"):
        return f"{raw[4:]} ({tr('command line', lang)})"
    if raw.startswith("login:"):
        return f"{raw[6:]} ({tr('sign-in', lang)})"
    return raw


def value(raw: str | None) -> tuple[str, str]:
    """(short line, full text) for an audit value: JSON is shown as key: value lines, not as one blob."""
    if not raw:
        return "", ""
    try:
        data = json.loads(raw)
    except ValueError:
        return raw[:120], raw
    if not isinstance(data, dict):
        return raw[:120], raw
    lines: list[str] = []

    def walk(prefix: str, obj: dict) -> None:
        for k, v in obj.items():
            if isinstance(v, dict):
                walk(f"{prefix}{k} → ", v)
            else:
                lines.append(f"{prefix}{k}: {_plain(v)}")

    walk("", data)
    if len(lines) <= 1:
        return (lines[0] if lines else ""), ""
    return lines[0][:120] + " …", "\n".join(lines[1:])


def _plain(v: object) -> str:
    if isinstance(v, list):
        return ", ".join(_plain(x) for x in v) or "—"
    if isinstance(v, dict):
        return ", ".join(f"{k}={_plain(x)}" for k, x in v.items())
    if v is None or v == "":
        return "—"
    return str(v)
