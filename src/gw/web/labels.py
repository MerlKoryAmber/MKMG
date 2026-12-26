"""Human labels for codes the console shows (audit actions, queue names), so no raw code reaches the user."""

from __future__ import annotations

import json
import re

from gw.i18n import N_, tr

# details the checks write in English (the filter has no language); shown translated in the message card
CHECK_DETAILS = (N_("internal or welcomed network"), N_("switched off"),
                 N_("an archive could not be checked in full"), N_("outbound"), N_("signature valid"),
                 N_("signature invalid"), N_("signed, not verified"), N_("author domain aligned"),
                 N_("no Received-SPF header"))
LONG_LIST = 5  # an audit line of a longer list names only what was added and removed
# fields of a rule or a group in an audit line
AUDIT_KEYS = {"name": N_("Name"), "direction": N_("Direction"), "priority": N_("Priority"),
              "enabled": N_("Rule is on"), "from": N_("From"), "to": N_("To"), "what": N_("What"),
              "when": N_("When"), "actions": N_("Action"), "description": N_("Description"),
              "items": N_("Objects"), "kind": N_("Kind"), "mode": N_("Match"),
              "modes": N_("Match in the blocks")}


def audit_action(code: str, lang: str) -> str:
    labels = {
        "rule.set": tr("Rule saved", lang),
        "rule.delete": tr("Rule deleted", lang),
        "rule.order": tr("Order of rules changed", lang),
        "model.forget": tr("Model labels deleted", lang),
        "letter.test": tr("Test letter sent", lang),
        "report.send": tr("Daily report sent by hand", lang),
        "group.set": tr("Object group saved", lang),
        "group.delete": tr("Object group deleted", lang),
        "setting.set": tr("Setting changed", lang),
        "import.run": tr("Import from another gateway", lang),
        "backup.restore": tr("Backup restored", lang),
        "backup.download": tr("Backup downloaded", lang),
        "backup.upload": tr("Backup uploaded", lang),
        "backup.delete": tr("Backup deleted", lang),
        "user.add": tr("Console account added", lang),
        "user.set": tr("Console account changed", lang),
        "user.delete": tr("Console account deleted", lang),
        "user.locked": tr("Console account locked after failed sign-ins", lang),
        "login.ok": tr("Signed in to the console", lang),
        "login.password": tr("Password accepted, waiting for the second factor", lang),
        "login.failed": tr("Failed sign-in to the console", lang),
        "login.out": tr("Signed out of the console", lang),
        "login.portal": tr("Signed in to the quarantine", lang),
        "login.portal.failed": tr("Failed sign-in to the quarantine", lang),
        "login.portal.out": tr("Signed out of the quarantine", lang),
        "login.link": tr("Opened the quarantine by a link from a letter", lang),
        "sender.delay": tr("Sender over the limit, delayed", lang),
        "sender.block": tr("Sender over the limit, blocked", lang),
        "sender.unblock": tr("Sender unblocked", lang),
        "syslog.test": tr("Test event sent to the syslog server", lang),
        "login.api.failed": tr("Request to the API with a wrong key", lang),
        "api.key.add": tr("API key made", lang),
        "api.key.delete": tr("API key revoked", lang),
        "login.dev": tr("Sign-in without a password (development mode)", lang),
        "userlist.welcome.add": tr("Added to a personal welcomelist", lang),
        "userlist.welcome.delete": tr("Removed from a personal welcomelist", lang),
        "userlist.block.add": tr("Added to a personal blocklist", lang),
        "userlist.block.delete": tr("Removed from a personal blocklist", lang),
        "network.set": tr("Network changed, waiting for confirmation", lang),
        "network.keep": tr("Network change confirmed", lang),
        "network.return.timeout": tr("Previous network returned: no confirmation in time", lang),
        "network.return.reboot": tr("Previous network returned: restart before the confirmation", lang),
        "network.return.failed": tr("Network change failed, previous network returned", lang),
        "network.return.error": tr("Previous network could not be returned, trying again", lang),
        "network.return.manual": tr("Previous network returned by hand", lang),
        "terminal.open": tr("Server console opened", lang),
        "terminal.close": tr("Server console closed", lang),
        "console.port.set": tr("Port of the console changed, waiting for a sign-in there", lang),
        "console.port.keep": tr("Port of the console confirmed", lang),
        "console.port.keep.busy": tr(
            "New port of the console stays: another service has the previous one", lang),
        "console.port.return.timeout": tr(
            "Previous port of the console returned: nobody opened the new one", lang),
        "console.port.return.failed": tr(
            "Previous port of the console returned: the new one did not work", lang),
        "console.port.return.reboot": tr(
            "Previous port of the console returned: not confirmed before a reboot", lang),
        "time.zone": tr("Time zone of the server changed", lang),
        "release": tr("Released", lang),
        "delete": tr("Deleted", lang),
        "expire": tr("Expired", lang),
        "redirect": tr("Sent to another recipient", lang),
        "notify": tr("Notification sent", lang),
        "bcc": tr("Copy sent", lang),
        "label.ham": tr("Marked as not spam", lang),
        "label.spam": tr("Marked as spam", lang),
        "label.clear": tr("Mark removed", lang),
    }
    if code in labels:
        return labels[code]
    if code.startswith("root."):
        return tr("Server task", lang) + ": " + task(code[5:], lang)
    if code.endswith(".import"):  # written by an earlier version
        return labels["import.run"]
    return code


def reject_kind(code: str, lang: str) -> str:
    """Why a message was refused on receipt (reject_stats.KINDS)."""
    labels = {
        "dnsbl": tr("Client is on a DNS blocklist", lang),
        "busy": tr("Gateway out of resources (receiving processes or disk space)", lang),
        "limit": tr("Too many connections or messages", lang),
        "tls": tr("Connection without encryption from a domain that needs TLS", lang),
        "sender_limit": tr("Sender over the limit of outgoing recipients", lang),
        "greeting": tr("Client broke the SMTP rules at the greeting", lang),
        "spf": tr("SPF: the client may not send for this domain", lang),
        "unavailable": tr("Check not possible (database, mailbox list, SPF)", lang),
        "no_mailbox": tr("No such mailbox", lang),
        "not_yet": tr("Mailbox not in the list yet", lang),
        "sender_domain": tr("Sender domain does not exist or takes no mail", lang),
        "helo": tr("Wrong HELO name", lang),
        "client_name": tr("Client has no host name", lang),
        "access": tr("Client is not in the allowed networks", lang),
        "relay": tr("Recipient domain is not ours", lang),
        "bad_address": tr("Recipient address is malformed", lang),
        "size": tr("Message is too large", lang),
        "other": tr("Other", lang),
    }
    return labels.get(code, code)


def task(kind: str, lang: str) -> str:
    labels = {
        "apply": tr("Apply the configuration", lang),
        "queue-flush": tr("Flush the queue", lang),
        "queue-delete": tr("Delete queued messages", lang),
        "queue-hold": tr("Hold queued messages", lang),
        "queue-release": tr("Release held messages", lang),
        "queue-requeue": tr("Requeue messages", lang),
        "restart": tr("Restart a service", lang),
        "backup": tr("Make a backup", lang),
        "backup-index": tr("Refresh the list of backups", lang),
        "backup-show": tr("Compare a backup with the present state", lang),
        "backup-restore": tr("Restore a backup", lang),
        "backup-give": tr("Encrypt a backup for the download", lang),
        "backup-take": tr("Take in an uploaded backup", lang),
        "backup-delete": tr("Delete a backup", lang),
        "mfa-secret": tr("Change the secret of MK 2FA", lang),
        "ad-secret": tr("Change the AD password", lang),
        "ad-sync": tr("Download the mailbox list from AD", lang),
        "certificate": tr("Install a certificate", lang),
        "dkim-keygen": tr("Create a DKIM key", lang),
        "dkim-import": tr("Take the DKIM key of another gateway", lang),
        "spamrules-update": tr("Update the spam rules", lang),
        "spamrules-rollback": tr("Go back to the previous spam rules", lang),
        "model-train": tr("Train a candidate model", lang),
        "model-apply": tr("Use the candidate model", lang),
        "model-revert": tr("Go back to the previous model", lang),
        "net-apply": tr("Change the network", lang),
        "net-keep": tr("Confirm the network change", lang),
        "net-revert": tr("Return the previous network", lang),
        "net-audit": tr("Record the return of the network in the audit log", lang),
        "port-apply": tr("Change the port of the console", lang),
        "port-keep": tr("Confirm the port of the console", lang),
        "timezone": tr("Change the time zone of the server", lang),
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


def size(n: int | None, lang: str) -> str:
    """Bytes as people read them."""
    if not n:
        return ""
    if n < 1024:
        return f"{n}\u00a0{tr('B', lang)}"
    big = n >= 1024 * 1024
    amount = f"{n / (1024 * 1024 if big else 1024):.1f}".removesuffix(".0")
    unit = tr("MB", lang) if big else tr("KB", lang)
    return f"{amount.replace('.', ',') if lang == 'ru' else amount}\u00a0{unit}"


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
        "clean": tr("clean", lang),
        "virus": tr("virus found", lang),
        "partial": tr("not fully scanned", lang),
        "encrypted": tr("with a password", lang),
        "no_archive": tr("no archives", lang),
        "no_documents": tr("no documents", lang),
        "no_macros": tr("no macros", lang),
        "found": tr("macros found", lang),
        "scored": tr("scored", lang),
        "skipped": tr("skipped", lang),
        "not_checked": tr("not checked", lang),
        "error": tr("error", lang),
        "listed": tr("listed", lang),
        "fail_none": tr("fail, the domain asks for nothing", lang),
        "fail_quarantine": tr("fail, the domain asks to quarantine", lang),
        "fail_reject": tr("fail, the domain asks to reject", lang),
        "bad_from": tr("From is missing or ambiguous", lang),
    }
    return labels.get(code, code)


def check(source: str, lang: str) -> str:
    """Name of a check in a message card (the verdict source)."""
    labels = {
        "mime": tr("Message structure (MIME)", lang),
        "antivirus": tr("Antivirus", lang),
        "archive": tr("Archives", lang),
        "macros": tr("Office macros", lang),
        "spam": tr("Spam filter", lang),
        "kam": tr("KAM rules", lang),
        "spf": "SPF",
        "dkim": "DKIM",
        "dmarc": "DMARC",
        "model": tr("Learning model (shadow mode)", lang),
        "dnsbl": tr("DNS blocklists", lang),
    }
    return labels.get(source, source)


def rule_action(code: str, lang: str) -> str:
    """A rule action as it is named in Action objects."""
    labels = {
        "accept": tr("Accept (deliver)", lang),
        "block": tr("Block", lang),
        "quarantine": tr("Quarantine", lang),
        "remove_attachments": tr("Remove attachments", lang),
        "header": tr("Add header", lang),
        "disclaimer": tr("Disclaimer", lang),
        "notify": tr("Notification", lang),
        "bcc": tr("Blind copy", lang),
        "bounce": tr("Bounce (report to the sender)", lang),
        "drop": tr("Drop (no report)", lang),
        "header_remove": tr("Remove header", lang),
        "subject_tag": tr("Tag the subject", lang),
        "redirect": tr("Change recipient", lang),
    }
    if code.startswith("tag:"):
        return tr("Tag", lang) + ": " + code[4:]
    if code.startswith("route:"):
        return tr("Deliver via", lang) + ": " + code[6:]
    if code.startswith("add_points:"):
        points, _sep, unused = code[11:].partition(":")
        note = tr("not counted, the personal list of the recipient decides", lang)
        return tr("Add points", lang) + f": {points.replace('-', '−')}" + (f" ({note})" if unused else "")
    if code.startswith(("score+", "score-")):  # a personal list
        return tr("Spam score", lang) + f": {code[5:].replace('-', '−')}"
    return labels.get(code, audit_action(code, lang))


def service(state: str, lang: str) -> str:
    """systemd state of a service."""
    labels = {
        "active": tr("running", lang),
        "inactive": tr("stopped", lang),
        "off": tr("Off", lang),
        "failed": tr("failed", lang),
        "activating": tr("starting", lang),
        "deactivating": tr("stopping", lang),
        "reloading": tr("reloading", lang),
    }
    return labels.get(state, state or tr("unknown", lang))


def audit_object(action: str, obj: str | None, lang: str) -> str:
    """The object of an audit line: a setting by its label (comments of a list as such), others as stored."""
    obj = obj or ""
    if action == "setting.set":
        return setting(obj, lang)
    if action == "rule.order":
        return tr(obj, lang)
    if action == "model.forget":
        from gw.model.manage import SOURCE_NAMES

        return tr(SOURCE_NAMES.get(obj, obj), lang)
    if action.startswith("userlist.") and (m := re.match(r"cn=((?:\\.|[^,\\])+)", obj, re.I)):
        return m[1]  # the mailbox by its name in AD, not by its whole path there
    return obj


def audit_value(action: str, raw: str | None, lang: str) -> tuple[str, str]:
    """(short, full) of an audit value; console accounts show the role and state in words."""
    if action in ("user.add", "user.set", "user.delete") and raw:
        from gw.web.auth import ROLE_LABELS

        words = []
        raw, commented, comment = raw.partition(" comment=")
        for part in raw.split():
            if part in ROLE_LABELS:
                words.append(tr(ROLE_LABELS[part], lang))
            elif part == "enabled=True":
                words.append(tr("enabled", lang))
            elif part == "enabled=False":
                words.append(tr("disabled", lang))
            elif part == "password":
                words.append(tr("password changed", lang))
            elif part == "second_factor":
                words.append(tr("second factor", lang))
            else:
                words.append(part)
        if commented:
            words.append(f"{tr('comment', lang)}: {comment or '—'}")
        return ", ".join(words), ""
    if action.startswith("login.") and raw:
        try:
            got = json.loads(raw)
        except ValueError:
            return value(raw)  # one odd line never closes the whole page
        words = {"unknown": tr("unknown account", lang), "locked": tr("the account is locked", lang),
                 "disabled": tr("the account is disabled", lang),
                 "key": tr("the key is wrong, revoked or expired", lang),
                 "address": tr("the key does not work from this address", lang),
                 "second_factor": tr("the second factor was not confirmed", lang),
                 "mfa_refused": tr("MK 2FA does not confirm this account", lang),
                 "mfa_busy": tr("too many requests to MK 2FA", lang),
                 "mfa_down": tr("MK 2FA does not answer", lang),
                 "more": tr("further failures from there in this minute are not listed", lang)}
        account = None if action == "login.api.failed" else words.get(got.get("account"))
        return ", ".join(x for x in (got.get("client_ip"), account, words.get(got.get("reason"))) if x), ""
    if action == "api.key.add" and raw:
        from gw.web.pages_api import RIGHT_LABELS, SCOPE_LABELS, TERM_LABELS

        try:
            got = json.loads(raw)
        except ValueError:
            return value(raw)
        return "; ".join([tr(SCOPE_LABELS[got["scope"]], lang),
                          ", ".join(tr(RIGHT_LABELS[r], lang) for r in got["rights"]),
                          ", ".join(got["networks"]) or tr("Any address", lang),
                          tr(TERM_LABELS[got["days"]], lang)]), ""
    if action == "terminal.close" and raw:
        from gw.web.pages_terminal import REASONS

        got = json.loads(raw)
        return (tr(REASONS.get(got["reason"], got["reason"]), lang) + " "
                + tr("Open for %(num)s min.", lang) % {"num": got["minutes"]}), ""
    return value(raw)


def setting_value(key: str, raw: str | None, lang: str) -> tuple[str, str]:
    """A stored setting as its page shows it: names of choices, units, the columns of a list."""
    from gw.settings.registry import REGISTRY
    from gw.web import setting_forms as forms
    from gw.web.pages_config import CHOICE_LABELS

    try:
        data = json.loads(raw) if raw else None
    except ValueError:
        return value(raw)
    d = REGISTRY.get(key)
    if data is None or d is None or isinstance(data, dict | list):
        return value(raw)
    if key.endswith(".comments"):
        lines = [f"{k}: {v}" for k, v in forms.comments_of(str(data)).items()]
    elif key in forms.COLUMNS:
        lines = [_entry(forms, key, cells, lang) for cells in forms.rows(key, str(data))]
    else:
        lines = forms.decorate({"choices": [(c, tr(CHOICE_LABELS.get(c, c), lang)) for c in d.choices],
                                "unit": tr(d.unit, lang) if d.unit else ""}, key, data, lang)["display"]
    if not lines:
        return tr("not set", lang), ""
    line = ", ".join(lines)
    return (line, "") if len(line) <= 120 else _short(lines)


def _entry(forms, key: str, cells: list[str], lang: str) -> str:
    """One row of a list in one line: "partner.example: Encryption / Not required"."""
    if key in forms.PAIRED:
        host = f"{cells[1]}:{cells[2] or 25}" + (f" ({tr('MX lookup', lang)})" if cells[3] else "")
        return f"{cells[0]} → {host}"
    if key == forms.TLS:
        names = [tr(dict(forms.CHOICES[kind]).get(v, v), lang)
                 for v, kind in zip(cells[1:3], ("tls_out", "tls_in"), strict=True)]
        return f"{cells[0]}: {' / '.join(names)}"
    if key == forms.DNSBL:
        codes = f"{cells[1]}, " if cells[1] else ""
        return f"{cells[0]} ({codes}{tr('Weight', lang).lower()} {cells[2]})"
    return " = ".join(x for x in cells[:2] if x) if key == forms.SCORES else cells[0]


def audit_pair(action: str, old: str | None, new: str | None, lang: str,
               obj: str | None = "") -> list[tuple[str, str]]:
    """Was / became of an audit line. A changed rule or group shows only the lines that differ. An old or
    damaged line is shown as it is stored: one line never closes the whole page."""
    try:
        pair = _pair(action, old, new, lang, obj or "")
    except (ArithmeticError, AttributeError, LookupError, TypeError, ValueError):
        return [value(old), value(new)]
    # the words are the same, the values are not: then the values
    return [value(old), value(new)] if old and new and old != new and pair[0] == pair[1] else pair


def _pair(action: str, old: str | None, new: str | None, lang: str, obj: str) -> list[tuple[str, str]]:
    if action in ("rule.set", "group.set", "rule.delete", "group.delete"):
        was, now = _fields(old), _fields(new)
        if was and now:
            changed = [k for k in dict.fromkeys([*was, *now]) if was.get(k) != now.get(k)]
            if changed:
                return [_short(x) for x in _changes(was, now, changed, lang)]
        if was or now:
            return [_short(_named(was, lang)), _short(_named(now, lang))]
    if action == "rule.order":
        return [_short([", ".join(json.loads(v)["order"])]) if v else ("", "") for v in (old, new)]
    if action == "setting.set":
        return [setting_value(obj, v, lang) for v in (old, new)]
    return [audit_value(action, v, lang) for v in (old, new)]


def _short(lines: list[str]) -> tuple[str, str]:
    if not lines:
        return "", ""
    if len(lines[0]) > 120:  # cut: the full text repeats it whole
        return lines[0][:120] + " …", "\n".join(lines)
    return (lines[0], "") if len(lines) == 1 else (lines[0] + " …", "\n".join(lines[1:]))


def action_detail(raw: str | None, lang: str) -> str:
    """Detail of an action on a message: "attachment; item 448" in words."""
    m = re.match(r"(spam|virus|attachment); item (\d+)(.*)", raw or "", re.S)
    if m is None:
        return raw or ""
    kind = tr("Virus", lang) + ", " if m[1] == "virus" else ""
    text = f"{kind}{tr('quarantine item', lang)} {m[2]}{m[3]}"
    return text[0].upper() + text[1:]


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
        text = tr(ui, lang)
        try:
            return text.format(**getattr(exc, "params", {}))
        except (KeyError, IndexError, ValueError):  # a technical text with braces of its own
            return text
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
    if raw.startswith("api:"):
        return f"{raw[4:]} ({tr('API key', lang)})"
    if raw.startswith("link:"):
        return f"{raw[5:]} ({tr('link from a letter', lang)})"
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
    return _short(_flat(data))


def _flat(data: dict) -> list[str]:
    """One "key: value" line per value."""
    lines: list[str] = []

    def walk(prefix: str, obj: dict) -> None:
        for k, v in obj.items():
            if isinstance(v, dict):
                walk(f"{prefix}{k} → ", v)
            else:
                lines.append(f"{prefix}{k}: {_plain(v)}")

    walk("", data)
    return lines


def _fields(raw: str | None) -> dict:
    """The fields of a saved rule or group, the blocks of a rule among them."""
    try:
        data = json.loads(raw or "")
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    body = data.get("body")
    return {**{k: v for k, v in data.items() if k != "body"}, **(body if isinstance(body, dict) else {})}


def _named(fields: dict, lang: str) -> list[str]:
    from gw.rules.actions import BUILTIN
    from gw.web.pages_objects import KINDS, MODE_LABELS, _readable

    out = []
    for k, v in fields.items():
        if isinstance(v, bool):
            shown = tr("Yes", lang) if v else tr("No", lang)
        elif k == "direction":
            shown = {"in": tr("Inbound", lang), "out": tr("Outbound", lang),
                     "both": tr("Both directions", lang)}.get(str(v), _plain(v))
        elif k == "kind":
            shown = tr({**KINDS, "action": "Action Objects"}.get(str(v), str(v)), lang)
        elif k == "description":
            shown = _readable(str(v or ""), lang) or "—"
        elif k == "items" and isinstance(v, list):
            shown = "; ".join(_item(x, lang) for x in v) or "—"
        elif k == "mode":
            shown = tr(MODE_LABELS.get(str(v), str(v)), lang)
        elif k == "modes" and isinstance(v, dict):
            shown = "; ".join(f"{tr(AUDIT_KEYS.get(f, f), lang)}: {tr(MODE_LABELS.get(m, str(m)), lang)}"
                              for f, m in v.items())
        elif k == "actions" and isinstance(v, list):
            shown = _plain([tr(BUILTIN[x][1], lang) if isinstance(x, str) and x in BUILTIN else x for x in v])
        else:
            shown = _plain(v)
        out.append(f"{tr(AUDIT_KEYS.get(k, k), lang)}: {shown}")
    return out


def _item(x: object, lang: str) -> str:
    """An object of a group, or an action object, in words, as on its page."""
    from gw.rules import actions, objects
    from gw.rules.engine import OWN
    from gw.web.pages_filter import describe_actions
    from gw.web.pages_objects import describe

    try:
        kind, body = x["type"], x.get("value")
        # "header" is both an action (a value to set) and an object (an expression to match)
        if kind in OWN and not (isinstance(body, dict) and "regex" in body):
            return describe_actions([actions.describe(kind, body)], lang)[0]
        if any(kind in types for types in objects.TYPES.values()):
            return describe(kind, body, lang)
    except (AttributeError, LookupError, TypeError, ValueError):  # an old line may hold another form
        pass
    return _plain(x)


def _changes(was: dict, now: dict, changed: list[str], lang: str) -> tuple[list[str], list[str]]:
    """Only the changed fields; of a long list only what was taken out and what was added."""
    left, right = [], []
    for k in changed:
        a, b = was.get(k), now.get(k)
        if isinstance(a, list) and isinstance(b, list) and max(len(a), len(b)) > LONG_LIST:
            gone, came = [x for x in a if x not in b], [x for x in b if x not in a]
            name = tr(AUDIT_KEYS.get(k, k), lang)
            if gone or came:
                out, new = (_plain([_item(x, lang) for x in xs]) for xs in (gone, came))
                left.append(f"{name} ({len(a)}), {tr('removed', lang)}: {out}")
                right.append(f"{name} ({len(b)}), {tr('added', lang)}: {new}")
                continue
            left.append(f"{name} ({len(a)})")
            right.append(f"{name} ({len(b)}): {tr('only the order or repeats changed', lang)}")
            continue
        left += _named({k: a}, lang) if k in was else []
        right += _named({k: b}, lang) if k in now else []
    return left, right


def _plain(v: object) -> str:
    if isinstance(v, list):
        return ", ".join(_plain(x) for x in v) or "—"
    if isinstance(v, dict):
        return ", ".join(f"{k}={_plain(x)}" for k, x in v.items())
    if v is None or v == "":
        return "—"
    return str(v)
