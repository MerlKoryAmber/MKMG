"""The learning ports (ADR-0018 п. 5, ADR-0031): a message sent there is a sample, never delivered. One port
takes spam, the other normal mail.

Postfix hands it to ``mkmg learn`` (pipe). The checks run on the sample (or on the message forwarded as an
attachment): MIME, antivirus, SpamAssassin. Only the features are kept as a label (``spam`` from the
source ``port``, ``ham`` from ``hamport``); the text is not stored. SPF / DKIM are not counted: they would
describe whoever forwarded it.
"""

from __future__ import annotations

import json
import re
import secrets
from dataclasses import replace
from datetime import UTC, datetime
from email import policy
from email.parser import BytesParser

from sqlalchemy.orm import Session

from gw.db.models_model import Label
from gw.mail import checks
from gw.model import features as feat

KINDS = {"spam": ("spam", "port"), "ham": ("ham", "hamport")}  # port → (label, source)
ENABLED = {"spam": "learn.enabled", "ham": "learn.ham_enabled"}
SOURCES = ("mime", "antivirus", "spam")


_HEADER = re.compile(rb"^[!-9;-~]+:")


def sample_of(raw: bytes) -> bytes:
    """The forwarded message when the sample carries one as an attachment, otherwise the message itself."""
    try:
        return _inner(BytesParser(policy=policy.compat32).parsebytes(raw)) or raw
    except Exception:  # noqa: BLE001 — a broken sample is learnt as it is
        return raw


def _inner(msg) -> bytes | None:
    for part in msg.walk():
        if part.get_content_type() == "message/rfc822":
            inner = part.get_payload()
            if isinstance(inner, list) and inner:
                return inner[0].as_bytes()
    for part in msg.walk():  # Outlook and others often attach a forwarded .eml as octet-stream
        name = (part.get_filename() or "").lower()
        if name.endswith(".eml") and not part.is_multipart():
            data = part.get_payload(decode=True)
            if isinstance(data, bytes) and _HEADER.match(data):
                return data
    return None


def learn(session: Session, raw: bytes, services: checks.Services | None = None, kind: str = "spam") -> str:
    """Store one label; returns its id, or "" for normal mail with a virus in it (not learnt).

    Raises ``CheckUnavailable`` (Postfix retries) when a check is down."""
    body = sample_of(raw)
    cfg = replace(checks.CheckConfig.load(session), kam=False)
    results = [r for r in checks.run_checks(body, "in", None, cfg, services) if r.source in SOURCES]
    if kind == "ham" and any(r.source == "antivirus" and r.result in ("virus", "partial") for r in results):
        return ""
    label, source = KINDS[kind]
    f = feat.build([(r.source, r.result, r.score, r.detail) for r in results], len(body), "in")
    now = datetime.now(UTC)
    gw_id = "learn-" + secrets.token_hex(12)
    session.add(Label(gw_id=gw_id, label=label, source=source, at=now, received_at=now,
                      features=json.dumps(f, sort_keys=True), features_version=feat.VERSION))
    session.commit()
    return gw_id
