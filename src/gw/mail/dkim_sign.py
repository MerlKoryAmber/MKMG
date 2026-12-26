"""DKIM signing of outgoing mail (ADR-0014 п. 1).

Signed in the filter after the rules changed the message, just before it goes to the next hop. The key is
``/etc/mkmg/dkim/<selector>.key`` (root:mkmg 640, never in git). Signing on and no readable key → an error:
the caller defers the message (exit 75), it never leaves unsigned in silence.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from email.utils import getaddresses
from pathlib import Path

from gw.rules import facts as F
from gw.rules.objects import is_ours

SELECTOR = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DKIM_DIR = Path("/etc/mkmg/dkim")
MIN_BITS, MAX_BITS = 1024, 4096  # of a key made elsewhere; others need not check longer ones (RFC 8301)
# RFC 6376 §5.4.1: the header fields a signature should cover (only those present are signed)
HEADERS = (
    b"from",
    b"to",
    b"cc",
    b"subject",
    b"date",
    b"message-id",
    b"reply-to",
    b"in-reply-to",
    b"references",
    b"mime-version",
    b"content-type",
    b"content-transfer-encoding",
)


class DkimError(RuntimeError):
    """Signing is on but cannot be done (no key): the message waits in the queue."""


@dataclass(frozen=True)
class Signer:
    enabled: bool
    selector: str
    domains: frozenset[str]
    key: bytes = b""

    @classmethod
    def load(cls, settings, key_dir: Path | None = None) -> Signer:
        if settings.get("dkim.sign") != "on":
            return cls(False, "", frozenset())
        source = (
            settings.get("mail.relay_domains")
            if settings.get("dkim.sign_all") == "on"
            else settings.get("dkim.domains")
        )
        domains = frozenset(d.strip().lower() for d in re.split(r"[\s,]+", source or "") if d.strip())
        selector = settings.get("dkim.selector")
        path = (key_dir or DKIM_DIR) / f"{selector}.key"
        try:
            key = _traditional(path.read_bytes(), check=False)  # checked when it was written
        except OSError as exc:
            raise DkimError(f"DKIM signing is on but the key {path} cannot be read: {exc.strerror}") from exc
        except ValueError as exc:
            raise DkimError(f"DKIM signing is on but {path} is not an unencrypted RSA key") from exc
        return cls(True, selector, domains, key)

    def domain_for(self, raw: bytes) -> str | None:
        """The From domain when it is one we sign for, else None."""
        msg = F.parse(raw)
        addrs = [a for _n, a in getaddresses(msg.get_all("from", [])) if "@" in a]
        if len(addrs) != 1:  # no From or several: nothing to sign for
            return None
        domain = addrs[0].rpartition("@")[2].lower()
        return domain if is_ours(addrs[0], self.domains) else None

    def sign(self, raw: bytes) -> bytes:
        if not self.enabled:
            return raw
        domain = self.domain_for(raw)
        if domain is None:
            return raw
        import dkim  # dkimpy

        raw = drop_own_signature(raw, self.selector, domain)
        # dkimpy wants CRLF-free input consistently; keep the message bytes as they are and prepend the header
        signature = dkim.sign(
            raw,
            self.selector.encode(),
            domain.encode(),
            self.key,
            canonicalize=(b"relaxed", b"relaxed"),
            include_headers=list(HEADERS),
        )
        return signature.replace(b"\r\n", b"\n") + raw


def drop_own_signature(raw: bytes, selector: str, domain: str) -> bytes:
    """Remove a DKIM-Signature of our selector and domain already in the message (ADR-0014 п. 1)."""
    m = re.search(rb"(\r?\n)\r?\n", raw)
    head, body = (raw, b"") if m is None else (raw[: m.end(1)], raw[m.end(1):])
    fields: list[list[bytes]] = []
    for line in re.split(rb"(?<=\n)", head):
        if not line:
            continue
        if line[:1] in (b" ", b"\t") and fields:
            fields[-1].append(line)
        else:
            fields.append([line])

    def ours(field: list[bytes]) -> bool:
        text = b"".join(field)
        if not text.lower().startswith(b"dkim-signature:"):
            return False
        tags = {k.strip().lower(): v.strip() for k, _, v in
                (t.partition(b"=") for t in re.sub(rb"\s+", b"", text.split(b":", 1)[1]).split(b";"))}
        return tags.get(b"s") == selector.encode() and tags.get(b"d", b"").lower() == domain.encode()

    return b"".join(b"".join(f) for f in fields if not ours(f)) + body


def generate(selector: str, bits: int, key_dir: Path | None = None) -> str:
    """Create the private key (root, ``mkmg dkim keygen``); returns the DNS TXT value.
    An existing key is kept."""
    if (not isinstance(bits, int) or isinstance(bits, bool) or bits not in (1024, 2048, 4096)
            or not isinstance(selector, str) or not SELECTOR.fullmatch(selector)):
        raise DkimError("bad selector or key size")
    d = key_dir or DKIM_DIR
    d.mkdir(mode=0o750, parents=True, exist_ok=True)
    path = d / f"{selector}.key"
    if not path.exists():
        from cryptography.hazmat.primitives.asymmetric import rsa

        pem = _traditional_of(rsa.generate_private_key(public_exponent=65537, key_size=bits))
        tmp = d / f".{selector}.key.new"
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        tmp.replace(path)
    return dns_record(path.read_bytes())


def _traditional_of(key) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    return key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption())


def _traditional(pem: bytes, check: bool = True) -> bytes:
    """Any unencrypted RSA PEM (PKCS#1 or PKCS#8) as PKCS#1, the form dkimpy reads. The check of the numbers
    takes long (a second for 4096 bits, minutes for a made-up key) and holds every thread meanwhile."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    key = load_pem_private_key(pem, password=None, unsafe_skip_rsa_key_validation=not check)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("not an RSA key")
    return _traditional_of(key)


def imported(pem: bytes, check: bool = True) -> tuple[str, int]:
    """(the key in the form it is kept, its bits); ``ValueError`` when it is not a usable private key.
    The text of the error never quotes the key. ``check=False``: a key kept here, checked before."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    try:
        key = load_pem_private_key(pem, password=None, unsafe_skip_rsa_key_validation=True)
        bits = getattr(key, "key_size", 0)
        # the size first: the check of a huge key would stop the console for minutes
        out = _traditional(pem, check) if MIN_BITS <= bits <= MAX_BITS else b""
    except (ValueError, TypeError, UnsupportedAlgorithm):  # TypeError: a password is needed
        raise ValueError("not an unencrypted RSA key") from None
    if not out:
        raise ValueError(f"a key of {bits} bits")
    return out.decode("ascii"), bits


def present(selector: str, key_dir: Path | None = None) -> tuple[str, int] | None:
    """The key kept here for the selector, None when there is none that can be used."""
    try:
        return imported(((key_dir or DKIM_DIR) / f"{selector}.key").read_bytes(), check=False)
    except (OSError, ValueError):
        return None


def dns_record(private_pem: bytes) -> str:
    """``v=DKIM1; k=rsa; p=…`` for the public half of the key."""
    import base64

    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PublicFormat,
        load_pem_private_key,
    )

    pub = load_pem_private_key(private_pem, password=None).public_key()
    der = pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode()
