"""``gw_id`` — the message identifier carried in ``X-GW-ID`` and every log record (PLAN.md §4).

Format: ``gw-`` + 10 chars of millisecond time + 12 random chars, Crockford base32, lowercase.
Sortable by time, safe in headers, file names and URLs.
"""

from __future__ import annotations

import re
import secrets
import time

_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"
_PATTERN = re.compile(r"^gw-[0-9a-hjkmnp-tv-z]{22}$")


def _encode(value: int, length: int) -> str:
    out = []
    for _ in range(length):
        out.append(_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(out))


def new_gw_id(now_ms: int | None = None) -> str:
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    return "gw-" + _encode(ms, 10) + _encode(secrets.randbits(60), 12)


def is_gw_id(value: str) -> bool:
    return bool(_PATTERN.match(value))
