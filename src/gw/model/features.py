"""Features of a message for the shadow model: from the verdicts only, never from the message text
(ADR-0015 п. 2).

DNSBL (ADR-0020) and DMARC (ADR-0021) are features, never labels: added without a new VERSION, so earlier
labels stay usable (a label taken before has no such features: weight 0)."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable

from gw.mail.dnsbl import zones_of as dnsbl_zones

VERSION = 1
_TEST = re.compile(r"^[A-Z0-9_]{1,40}$")
_ZONE = re.compile(r"^[a-z0-9.\-]{1,100}$")


PORT_SOURCES = ("port", "hamport")  # labels of the learning ports (gw.model.learn)
# what is known only about a message the sender's server gave to this gateway itself
_PATH = re.compile(r"^(?:spf:|dkim:|dmarc:|dnsbl|sa:(?:T_)?(?:SPF_|DKIM|DMARC_|ARC_|RCVD_|RDNS_|HELO_|"
                   r"ALL_TRUSTED|NO_RELAYS|UNPARSEABLE_RELAY))")


def without_path(f: dict[str, float]) -> dict[str, float]:
    return {k: v for k, v in f.items() if not _PATH.match(k)}


Row = tuple[str, str, float | None, str | None]


def build(verdicts: Iterable[Row], size: int, direction: str) -> dict[str, float]:
    """``verdicts``: (source, result, score, detail) as stored in ``verdicts`` or produced by the checks."""
    f: dict[str, float] = {"bias": 1.0, f"dir:{direction}": 1.0,
                           "size_log": round(math.log10(max(size, 1)), 3)}
    # only these sources count: the model's own verdict is never learnt from
    for source, result, score, detail in verdicts:
        if source == "spam" and result == "scored" and score is not None:
            f["sa_score"] = max(-20.0, min(float(score), 50.0)) / 10.0
            for test in (detail or "").split(","):
                test = test.strip()
                if _TEST.match(test):
                    f[f"sa:{test}"] = 1.0
        elif source == "dnsbl" and result in ("listed", "clean", "error") and score is not None:
            f["dnsbl_score"] = max(-20.0, min(float(score), 50.0)) / 10.0
            if result == "listed":
                f["dnsbl:listed"] = 1.0
            for zone in dnsbl_zones(detail):
                if _ZONE.match(zone):
                    f[f"dnsbl:{zone}"] = 1.0
        elif source in ("mime", "antivirus", "spf", "dkim", "dmarc"):
            f[f"{source}:{result}"] = 1.0
    return f
