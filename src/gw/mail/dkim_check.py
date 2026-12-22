"""DKIM signatures that can confirm the author's domain (ADR-0021), verified with dkimpy.

The sender controls the headers, the body and the key record. So everything that costs time is bounded here:
one C call (a regular expression, a power) cannot be interrupted by the filter watchdog.
"""

from __future__ import annotations

import re
from collections.abc import Callable

import dkim
import dkim.canonicalization as canon

from gw.mail.from_domain import ascii_domain
from gw.mail.txt_dns import Dns, DnsTrouble

MAX_VERIFIED = 5  # signatures of the author's organisation that are looked into
MAX_SIGNATURES = 20  # signatures looked at
MAX_SIGNATURE = 8192  # bytes of one DKIM-Signature header; real ones take about 1 KB
MAX_SIGNED_NAMES = 100  # names in h=; every one is looked for among all headers
MAX_HEADERS = 1000
MAX_KEY_BITS = 4096
MAX_EXPONENT_BITS = 32
_FIELD = re.compile(rb"[\x21-\x7e]+?:")  # what dkimpy accepts as the start of a header


def _strip_trailing_whitespace(content: bytes) -> bytes:
    """Same result as in dkimpy, whose regular expression is quadratic in the length of a run of spaces."""
    lines = content.split(b"\r\n")
    return b"\r\n".join([*(line.rstrip(b"\t ") for line in lines[:-1]), lines[-1]])


def _strip_trailing_lines(content: bytes) -> bytes:
    """Same result as in dkimpy, which walks over the empty lines one by one in Python."""
    tail = content[len(content.rstrip(b"\r\n")):]
    regular = max(tail.rfind(b"\n\n"), tail.rfind(b"\r\r")) + 1  # from here on CR and LF take turns
    pairs = (len(tail) - regular) // 2 if tail.endswith(b"\r\n") else 0
    return content[:len(content) - 2 * (pairs - 1)] if pairs else content + b"\r\n"


# looked up by name when a body is prepared
canon.strip_trailing_whitespace = _strip_trailing_whitespace
canon.strip_trailing_lines = _strip_trailing_lines


def _readable(raw: bytes) -> tuple[bytes, set[bytes]]:
    """The message without header lines dkimpy refuses (it would refuse the whole message with them).

    And the names those lines may be read as: a signature over such a name proves nothing."""
    head, sep, body = raw, b"", b""
    m = re.search(rb"\r?\n\r?\n", raw)
    if m:
        head, sep, body = raw[:m.start()], m.group(0), raw[m.end():]
    out = []
    dropped: set[bytes] = set()
    keep = False
    for line in head.split(b"\n"):
        if line[:1] not in (b" ", b"\t"):
            keep = _FIELD.match(line) is not None
            if not keep:
                dropped.add(re.sub(rb"[^\x21-\x7e]", b"", line.partition(b":")[0]).lower())
        if keep:
            out.append(line)
    return b"\n".join(out) + sep + body, dropped


def _usable(record: bytes) -> bool:
    """False for an RSA key whose check would take seconds to hours."""
    try:
        pk, bits, kind, _ = dkim.evaluate_pk("key", record)
    except Exception:  # noqa: BLE001 — not a key at all: dkimpy says so again and the signature is invalid
        return True
    return kind != b"rsa" or (bits <= MAX_KEY_BITS and pk["publicExponent"].bit_length() <= MAX_EXPONENT_BITS)


def _covers_body(verifier: dkim.DKIM, tags: dict[bytes, bytes]) -> bool:
    """False when ``l=`` leaves the end of the body unsigned: anybody could have added it (RFC 6376 §8.2)."""
    if b"l" not in tags:
        return True
    policy = canon.CanonicalizationPolicy.from_c_value(tags.get(b"c"))
    return int(tags[b"l"]) >= len(policy.canonicalize_body(verifier.body))


def _refusal(tags: dict[bytes, bytes], dropped: set[bytes]) -> str:
    if tags.get(b"a", b"").lower() == b"rsa-sha1":  # RFC 8301: must not be accepted
        return "rsa-sha1 not accepted"
    names = [h.strip().lower() for h in tags.get(b"h", b"").split(b":")]
    if b"from" not in names:
        return "does not cover From"
    if len(names) > MAX_SIGNED_NAMES:
        return "signs too many names"
    if dropped.intersection(names):
        return "covers a header that is written wrongly"
    return ""


def check(raw: bytes, dns: Dns, org: str, aligned: Callable[[str, bool], bool],
          strict: bool) -> tuple[bool, bool, list[str]]:
    """(an aligned signature is valid, DNS trouble on the way, what was found).

    ``org``: the organisation of the author's domain."""
    trouble = failed_dns = False
    notes: list[str] = []

    def key(name: bytes, timeout: float = 0) -> bytes | None:  # noqa: ARG001 — dkimpy passes its own timeout
        nonlocal failed_dns
        try:
            found = dns.txt(name.decode("ascii").rstrip("."))
        except UnicodeDecodeError:
            return None
        except DnsTrouble as exc:
            failed_dns = True
            raise dkim.DnsTimeoutError(str(exc)) from exc
        return found[0] if found and _usable(found[0]) else None

    try:
        readable, dropped = _readable(raw)
        verifier = dkim.DKIM(readable)
        if len(verifier.headers) > MAX_HEADERS:
            return False, False, ["DKIM not checked: too many headers"]
        signatures = [v for n, v in verifier.headers if n.lower() == b"dkim-signature"]
    except Exception as exc:  # noqa: BLE001 — headers dkimpy cannot read: nothing is signed
        return False, False, [f"DKIM unreadable ({type(exc).__name__})"]
    looked = 0
    for i, value in enumerate(signatures[:MAX_SIGNATURES]):
        domain = None
        if len(value) <= MAX_SIGNATURE:
            try:
                tags = dkim.parse_tag_value(value)
                domain = ascii_domain(tags[b"d"].decode("utf-8"))
            except Exception:  # noqa: BLE001 — a broken signature is no signature
                domain = None
        if domain is None:
            notes.append("DKIM broken signature")
            continue
        if not (domain == org or domain.endswith("." + org)):  # nobody else's costs anything
            notes.append(f"DKIM {domain} not aligned")
            continue
        # the first signature is always looked into; the time limit then ends the work, not only the lookups
        if looked == MAX_VERIFIED or (looked and dns.expired()):
            notes.append("more DKIM signatures not checked")
            break
        looked += 1
        try:
            if not aligned(domain, strict):
                notes.append(f"DKIM {domain} not aligned")
                continue
        except DnsTrouble:
            trouble = True
            notes.append(f"DKIM {domain} no DNS answer")
            continue
        refusal = _refusal(tags, dropped)
        if refusal:
            notes.append(f"DKIM {domain} {refusal}")
            continue
        failed_dns = False
        try:
            valid = verifier.verify(idx=i, dnsfunc=key)
            if valid and not _covers_body(verifier, tags):
                notes.append(f"DKIM {domain} does not cover the whole body")
                continue
        except Exception:  # noqa: BLE001 — dkimpy raises on anything it cannot accept
            valid = False
        if valid:
            return True, trouble, [*notes, f"DKIM {domain} pass"]
        trouble = trouble or failed_dns
        notes.append(f"DKIM {domain} " + ("no DNS answer" if failed_dns else "invalid"))
    return False, trouble, notes or ["no DKIM signature"]
