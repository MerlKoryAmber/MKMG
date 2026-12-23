"""Changes rules make to a message: set or remove a header, tag the subject, remove attachments (ADR-0012),
add a disclaimer (ADR-0014). Another recipient and another delivery host are applied by the dispatcher.

Header changes work on the raw header section (the rest of the message is left byte for byte).
Removing attachments re-serialises the message: the removed parts are replaced by a short text
notice; the original goes to the attachment quarantine when the action asks for it.
"""

from __future__ import annotations

import html
import re
from email.header import Header

from gw.rules import facts as F
from gw.rules import objects
from gw.rules.engine import Change

NOTICE = {
    "en": "The attachment \"{name}\" ({ctype}) was removed by the mail gateway. Message id: {gw_id}.",
    "ru": "Вложение «{name}» ({ctype}) удалено почтовым шлюзом. Идентификатор письма: {gw_id}.",
}
_SPLIT = re.compile(rb"(\r?\n)\r?\n")


def _encode(value: str) -> str:
    try:
        value.encode("ascii")
        return value
    except UnicodeEncodeError:
        return Header(value, "utf-8").encode()


def remove_header(raw: bytes, field: str) -> bytes:
    """Remove every ``field`` header (with its folded lines); the body is left byte for byte."""
    m = _SPLIT.search(raw)
    head, body = (raw, b"") if m is None else (raw[: m.end(1)], raw[m.end(1):])
    name = field.strip().lower().encode()
    kept, skipping = [], False
    for line in re.split(rb"(?<=\n)", head):
        if not line:
            continue
        if skipping and line[:1] in (b" ", b"\t"):
            continue
        skipping = line.split(b":", 1)[0].strip().lower() == name
        if not skipping:
            kept.append(line)
    return b"".join(kept) + body


def tag_subject(raw: bytes, subject: str, tag: str, position: str = "prefix") -> tuple[bytes, str]:
    """Put ``tag`` before (or after) the subject once: a subject that already has it is left alone.
    Returns (message, subject now)."""
    tag = " ".join(tag.split())
    if tag.lower() in subject.lower():
        return raw, subject
    new = f"{tag} {subject}".strip() if position != "suffix" else f"{subject} {tag}".strip()
    return set_header(raw, "Subject", new), new


def set_header(raw: bytes, field: str, value: str) -> bytes:
    """Replace every ``field`` header with one new value (added at the top of the header section)."""
    m = _SPLIT.search(raw)
    head, body = (raw, b"") if m is None else (raw[: m.end(1)], raw[m.end(1):])
    name = field.strip().lower().encode()
    kept, skipping = [], False
    for line in re.split(rb"(?<=\n)", head):
        if not line:
            continue
        if skipping and line[:1] in (b" ", b"\t"):
            continue
        skipping = line.split(b":", 1)[0].strip().lower() == name
        if not skipping:
            kept.append(line)
    new = f"{field.strip()}: {_encode(' '.join(value.split()))}\n".encode()
    return new + b"".join(kept) + body


def substitute(value: str, facts: F.Facts) -> str:
    score = facts.spam_score
    return (value.replace("__SCORE__", f"{score:.1f}" if score is not None else "-")
            .replace("__SUBJECT__", facts.subject))


def remove_attachments(raw: bytes, items: tuple[objects.Item, ...], gw_id: str,
                       lang: str, archives: dict[str, F.Archive] | None = None,
                       only: frozenset[F.Attachment] | None = None) -> tuple[bytes, list[str]]:
    """Replace attachments selected by ``items`` (all attachments when empty) with a notice. ``only``: exactly
    these instead (objects look at nothing but what an ``Attachment`` holds, so equal ones are alike)."""
    msg = F.parse(raw)
    removed: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        att = F.attachments_of_part(part, archives)
        if att is None:
            continue
        if only is not None and att not in only:
            continue
        if only is None and items and not any(objects.attachment_matches(i, att) for i in items):
            continue
        name = att.filename or "(no name)"
        removed.append(name)
        text = NOTICE.get(lang, NOTICE["en"]).format(name=name, ctype=att.content_type, gw_id=gw_id)
        part.clear_content()  # payload and Content-* headers only: the root keeps From/To/Subject
        part.set_content(text + "\n", subtype="plain", charset="utf-8", cte="8bit")
    if not removed:
        return raw, []
    return msg.as_bytes(), removed


SIGNED = ("multipart/signed", "multipart/encrypted", "application/pkcs7-mime", "application/x-pkcs7-mime")
SEPARATOR = "-" * 30


def add_disclaimer(raw: bytes, text: str, separator: bool = True) -> tuple[bytes, bool]:
    """Append ``text`` to the first plain and the first HTML body part. Signed or encrypted messages are left
    alone (a change would break the signature). Returns (message, changed)."""
    msg = F.parse(raw)
    if msg.get_content_type().lower() in SIGNED:
        return raw, False
    targets: dict[str, object] = {}
    for part in msg.walk():
        if part.is_multipart():
            if part.get_content_type().lower() in SIGNED:
                return raw, False
            continue
        if F.attachments_of_part(part) is not None:
            continue
        ctype = part.get_content_type().lower()
        if ctype in ("text/plain", "text/html") and ctype not in targets:
            targets[ctype] = part
    if not targets:
        return raw, False
    changed = False
    for ctype, part in targets.items():
        try:
            content = part.get_content()
        except (LookupError, ValueError):  # an unknown charset: leave this part as it is
            continue
        if ctype == "text/plain":
            sep = SEPARATOR + "\n" if separator else ""
            new = content.rstrip("\n") + "\n\n" + sep + text.strip() + "\n"
        else:
            block = ('<div class="mkmg-disclaimer">' + ("<hr>" if separator else "")
                     + html.escape(text.strip()).replace("\n", "<br>") + "</div>")
            m = re.search(r"</body\s*>", content, re.IGNORECASE)
            new = content[: m.start()] + block + content[m.start():] if m else content + block
        part.clear_content()
        part.set_content(new, subtype=ctype.split("/")[1], charset="utf-8", cte="quoted-printable")
        changed = True
    return (msg.as_bytes(), True) if changed else (raw, False)


def apply(raw: bytes, changes: tuple[Change, ...], facts: F.Facts, gw_id: str,
          lang: str) -> tuple[bytes, list[str]]:
    """All changes for one group of recipients, in rule order. Returns (message, removed attachment names)."""
    removed_all: list[str] = []
    subject = facts.subject
    for c in changes:
        params = dict(c.params)
        if c.type == "header":
            raw = set_header(raw, str(params["field"]), substitute(str(params["value"]), facts))
        elif c.type == "header_remove":
            raw = remove_header(raw, str(params["field"]))
        elif c.type == "subject_tag":
            raw, subject = tag_subject(raw, subject, substitute(str(params["tag"]), facts),
                                       str(params.get("position", "prefix")))
        elif c.type == "remove_attachments":
            everything = params.get("all")
            raw, removed = remove_attachments(raw, () if everything else c.items, gw_id, lang, facts.archives,
                                              None if everything else c.only)
            removed_all += removed
        elif c.type == "disclaimer":
            raw, _changed = add_disclaimer(raw, substitute(str(params["text"]), facts),
                                           bool(params.get("separator", True)))
    return raw, removed_all
