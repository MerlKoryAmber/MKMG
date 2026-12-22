"""ADR-0021: the DMARC verdict — From, the RFC 9989 tree walk, policy, alignment, DNS trouble."""

from __future__ import annotations

import base64

import dkim
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from gw.mail import checks, dkim_check, dmarc, scanners, watchdog
from gw.mail.from_domain import ascii_domain, author_domain
from gw.mail.spf import header as spf_header
from gw.mail.txt_dns import dns_txt as real_dns_txt

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption())
PUB = base64.b64encode(KEY.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
KEY_TXT = b"v=DKIM1; k=rsa; p=" + PUB


class Zone:
    """A resolver over a dict: bytes → one record, list → several, Exception → raised, missing → NXDOMAIN."""

    def __init__(self, table):
        self.table = table
        self.asked = []

    def __call__(self, name, _timeout):
        self.asked.append(name)
        value = self.table.get(name)
        if isinstance(value, Exception):
            raise value
        return [value] if isinstance(value, bytes) else value


def message(from_="a@example.org", extra=""):
    return f"From: {from_}\r\nTo: u@example.local\r\nSubject: hi\r\n{extra}\r\nhello\r\n".encode()


def signed(raw, domain, selector="s1", **kw):
    return dkim.sign(raw, selector.encode(), domain.encode(), PEM, include_headers=[b"from", b"subject"], **kw) + raw


def run(raw, zone, sender="b@bounce.example.net", spf="none", **kw):
    head = spf_header(spf or "none", "ok", "192.0.2.1", sender, "helo.example.net", "gw").partition(":")[2].strip()
    return dmarc.evaluate(raw, spf, kw.pop("received_spf", head), resolve=zone if callable(zone) else Zone(zone), **kw)


# --- From ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("value", "domain"), [
    ("a@example.org", "example.org"),
    ('"N" <a@Example.ORG>', "example.org"),
    ("b@bank.example <a@evil.example>", "evil.example"),  # clients use the brackets, the stdlib does not
    ('"b@bank.example" <a@evil.example>', "evil.example"),
    ('"a \\" b@bank.example" <a@evil.example>', "evil.example"),
    ("=?utf-8?q?b=40bank.example?= <a@evil.example>", "evil.example"),
    ("Doe, John <a@example.org>", "example.org"),
    ("N [x] <a@example.org.>", "example.org"),
    ("N <a@example.org", "example.org"),
    ("<@relay.example:a@example.org>", "example.org"),
    ("a@example.org (b@bank.example)", "example.org"),
    ("a@example.org, c@example.org", "example.org"),  # one domain is enough
    ("Team: a@example.org;", "example.org"),
    ("a @ example . org", "example.org"),
    ("Иван <a@почта.рф>", "xn--80a1acny.xn--p1ai"),
    ("a@example.org\r\n (x)", "example.org"),
])
def test_author_domain(value, domain):
    assert author_domain(message(value)) == (domain, "")


@pytest.mark.parametrize("value", [
    "a@example.org, b@bank.example", "<a@example.org> <b@bank.example>", "a@example.org <b@bank.example> c@x.org",
    "a@example.org;b@bank.example", "<b@bank.example> a@example.org", "undisclosed:;", "", "nobody", "<>",
    "a@[10.0.0.5]", "a@exa mple.org x@y.org", "a@-bad-.org", "=?utf-8?q?b=40bank.example?=",
    "a@" + "x" * 64 + ".org",
    # no end of a quote or a comment, nested brackets, a second "@": clients do not agree on the address
    'a@evil.example "<ceo@bank.example>', "a@evil.example (<ceo@bank.example>", "<ceo@bank.example <a@evil.example>",
    "<ceo@bank.example@evil.example>", "ceo@bank.example@evil.example",
    "ceo@bank.example,\x00 a@evil.example", "ceo@bank.example;\x00a@evil.example", "a@evil.example\x7f",
])
def test_ambiguous_or_missing_from_is_bad(value):
    domain, why = author_domain(message(value))
    assert domain is None and why
    assert run(message(value), {}).result == "bad_from"


def test_from_headers_are_counted_in_the_header_only():
    assert author_domain(message(extra="From: b@bank.example\r\n"))[0] is None
    assert author_domain(message(extra="FROM : b@bank.example\r\n"))[0] is None
    assert author_domain(b"Subject: x\n\nFrom: a@example.org\n")[0] is None
    assert author_domain(b"From: a@example.org\n\nFrom: b@bank.example\n")[0] == "example.org"
    assert author_domain(b"From: \xc8\xe2\xe0\xed <a@example.org>\n\nx")[0] == "example.org"  # cp1251 name
    assert author_domain(b"From: a@\xc8xample.org\n\nx")[0] is None


def test_ascii_domain():
    assert ascii_domain("EXAMPLE.org.") == "example.org" and ascii_domain("a..b") is None
    assert ascii_domain("") is None and ascii_domain("a b.org") is None


# --- records and the tree walk (examples of RFC 9989 §4.10) ---------------------------------------------------
def test_walk_asks_at_most_eight_names():
    assert dmarc.walk_names("a.b.c.d.e.f.g.h.i.j.mail.example.com") == [
        "a.b.c.d.e.f.g.h.i.j.mail.example.com", "g.h.i.j.mail.example.com", "h.i.j.mail.example.com",
        "i.j.mail.example.com", "j.mail.example.com", "mail.example.com", "example.com", "com"]
    assert dmarc.walk_names("a.mail.example.com") == ["a.mail.example.com", "mail.example.com", "example.com", "com"]
    for n in range(1, 20):
        assert len(dmarc.walk_names(".".join("x" * n))) == min(n, 8)


@pytest.mark.parametrize(("table", "org"), [
    ({"mail.example.com": b"v=DMARC1;p=none", "example.com": b"v=DMARC1;p=none"}, "example.com"),
    ({"mail.example.com": b"v=DMARC1;p=none;psd=n", "example.com": b"v=DMARC1;p=none"}, "mail.example.com"),
    ({"com": b"v=DMARC1;p=none;psd=y"}, "example.com"),
    ({"example.com": b"v=DMARC1;p=none;psd=y"}, "mail.example.com"),
    ({}, "a.mail.example.com"),
])
def test_organizational_domain(table, org):
    dns = dmarc.Dns(Zone({f"_dmarc.{k}": v for k, v in table.items()}), 5)
    name = "a.mail.example.com"
    assert dmarc.organizational(name, dmarc.tree_walk(dns, name)) == org


@pytest.mark.parametrize("txt", [
    b"p=reject; v=DMARC1", b"v=dmarc1; p=reject", b"v=DMARC2; p=reject", b"v=DMARC1; p=reject; p=none",
    b"v=DMARC1; p", b"v=spf1 -all", b"",
])
def test_not_a_policy_record(txt):
    assert dmarc.parse_record(txt) is None


def test_record_syntax_that_is_accepted():
    assert dmarc.parse_record(b" v = DMARC1 ;P=reject; ; rua=mailto:a@x.org?a=b;") == {
        "v": "DMARC1", "p": "reject", "rua": "mailto:a@x.org?a=b"}


# --- policy -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("author", "table", "result"), [
    ("example.org", {"_dmarc.example.org": b"v=DMARC1; p=reject"}, "fail_reject"),
    ("example.org", {"_dmarc.example.org": b"v=DMARC1; p=Quarantine; sp=none"}, "fail_quarantine"),
    ("example.org", {"_dmarc.example.org": b"v=DMARC1; p=none"}, "fail_none"),
    ("example.org", {"_dmarc.example.org": b"v=DMARC1; p=reject; t=y"}, "fail_quarantine"),
    ("example.org", {"_dmarc.example.org": b"v=DMARC1; p=quarantine; t=y"}, "fail_none"),
    ("example.org", {"_dmarc.example.org": b"v=DMARC1; p=none; t=y"}, "fail_none"),
    # a subdomain without its own record: sp when it exists, np when it does not, otherwise p
    ("m.example.org", {"_dmarc.example.org": b"v=DMARC1; p=reject"}, "fail_reject"),
    ("m.example.org", {"_dmarc.example.org": b"v=DMARC1; p=reject; sp=none; np=quarantine", "m.example.org": []},
     "fail_none"),
    ("m.example.org", {"_dmarc.example.org": b"v=DMARC1; p=none; sp=none; np=reject"}, "fail_reject"),
    ("m.example.org", {"_dmarc.example.org": b"v=DMARC1; p=none; sp=reject"}, "fail_reject"),
    # its own record wins, sp in it is not used
    ("m.example.org", {"_dmarc.example.org": b"v=DMARC1; p=reject", "_dmarc.m.example.org": b"v=DMARC1; p=none; sp=reject"},
     "fail_none"),
    # a public suffix that publishes a policy
    ("bank.example", {"_dmarc.example": b"v=DMARC1; p=none; sp=reject; psd=y", "bank.example": []}, "fail_reject"),
    # nothing to apply
    ("example.org", {}, "none"),
    ("example.org", {"_dmarc.example.org": [b"v=DMARC1; p=reject", b"v=DMARC1; p=none"]}, "none"),
    ("example.org", {"_dmarc.example.org": [b"other text", b"v=DMARC1; p=reject"]}, "fail_reject"),
    ("example.org", {"_dmarc.example.org": b"v=DMARC1; p=strange"}, "none"),
    ("example.org", {"_dmarc.example.org": b"v=DMARC1; p=strange; rua=mailto:a@example.org"}, "fail_none"),
    ("example.org", {"_dmarc.example.org": b"v=DMARC1; p=reject; sp=strange; rua=mailto:a@example.org"}, "fail_none"),
])
def test_policy_of_an_unconfirmed_message(author, table, result):
    assert run(message(f"a@{author}"), table).result == result


# --- SPF ----------------------------------------------------------------------------------------------------
REJECT = {"_dmarc.example.org": b"v=DMARC1; p=reject"}


@pytest.mark.parametrize(("sender", "spf", "record", "result"), [
    ("b@example.org", "pass", b"", "pass"),
    ("b@bounce.example.org", "pass", b"", "pass"),
    ("b@bounce.example.org", "pass", b"; aspf=s", "fail_reject"),
    ("b@example.org", "softfail", b"", "fail_reject"),
    ("b@evil.example", "pass", b"", "fail_reject"),  # the sender's own domain passes SPF: that proves nothing
    ("b@notexample.org", "pass", b"", "fail_reject"),
    ("b@org", "pass", b"", "fail_reject"),
])
def test_spf_alignment(sender, spf, record, result):
    assert run(message(), {"_dmarc.example.org": b"v=DMARC1; p=reject" + record}, sender, spf).result == result


def test_spf_of_the_null_sender_uses_helo():
    head = "pass (gw: ok) client-ip=192.0.2.1; envelope-from=<>; helo=mail.example.org;"
    assert run(message(), REJECT, "", "pass", received_spf=head).result == "pass"
    assert run(message(), REJECT, "", "pass", received_spf=head.replace("example.org", "evil.example")).result \
        == "fail_reject"
    # the sender's text inside the header is not taken for HELO
    planted = "pass (gw: helo=mail.example.org;) client-ip=192.0.2.1; envelope-from=<>; helo=evil.example;"
    assert run(message(), REJECT, "", "pass", received_spf=planted).result == "fail_reject"


def test_subdomain_that_is_its_own_organisation_is_not_aligned():
    table = {**REJECT, "_dmarc.tenant.example.org": b"v=DMARC1; p=none; psd=n"}
    assert run(message(), table, "b@tenant.example.org", "pass").result == "fail_reject"


# --- DKIM ---------------------------------------------------------------------------------------------------
def with_key(domain, table=REJECT):
    return {**table, f"s1._domainkey.{domain}": KEY_TXT}


@pytest.mark.parametrize(("domain", "record", "result"), [
    ("example.org", b"", "pass"),
    ("mail.example.org", b"", "pass"),
    ("mail.example.org", b"; adkim=s", "fail_reject"),
    ("evil.example", b"", "fail_reject"),
])
def test_dkim_alignment(domain, record, result):
    table = with_key(domain, {"_dmarc.example.org": b"v=DMARC1; p=reject" + record})
    assert run(signed(message(), domain), table).result == result


def test_dkim_parent_signs_for_a_subdomain_and_lf_line_ends():
    raw = signed(message("a@m.example.org"), "example.org")
    assert run(raw.replace(b"\r\n", b"\n"), with_key("example.org")).result == "pass"


def test_changed_message_or_missing_key_fails():
    raw = signed(message(), "example.org")
    assert run(raw.replace(b"hello", b"other"), with_key("example.org")).result == "fail_reject"
    res = run(raw, REJECT)
    assert res.result == "fail_reject" and "DKIM example.org invalid" in res.detail


def test_a_valid_signature_is_found_behind_broken_and_foreign_ones():
    raw = signed(message(), "example.org")
    foreign = b"DKIM-Signature: v=1; a=rsa-sha256; d=evil.example; s=x; h=from; bh=AAAA; b=AAAA\r\n"
    assert run(foreign * 15 + b"DKIM-Signature: rubbish\r\n" + raw, with_key("example.org")).result == "pass"


def test_number_of_verified_signatures_is_limited():
    own = b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=n%d; h=from; bh=AAAA; b=AAAA\r\n"
    zone = Zone(REJECT)
    res = run(b"".join(own % i for i in range(50)) + message(), zone)
    assert res.result == "fail_reject"
    assert len([n for n in zone.asked if "_domainkey" in n]) == dkim_check.MAX_VERIFIED


def test_weak_or_partial_signatures_do_not_count():
    sha1 = signed(message(), "example.org").replace(b"a=rsa-sha256", b"a=rsa-sha1")
    assert "rsa-sha1 not accepted" in run(sha1, with_key("example.org")).detail
    no_from = b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=s1; h=subject; bh=AAAA; b=AAAA\r\n" + message()
    assert "does not cover From" in run(no_from, with_key("example.org")).detail


# --- DNS trouble, SPF switched off ----------------------------------------------------------------------------
DOWN = dmarc.DnsTrouble("timeout")


def test_dns_trouble_is_never_a_pass_or_a_fail():
    raw = signed(message(), "example.org")
    assert run(raw, {"_dmarc.example.org": DOWN}).result == "temperror"
    assert run(raw, {**REJECT, "s1._domainkey.example.org": DOWN}).result == "temperror"
    assert run(message(), {**REJECT, "_dmarc.b.example.org": DOWN}, "x@b.example.org", "pass").result == "temperror"
    # what is confirmed stays confirmed
    assert run(raw, {**with_key("example.org"), "_dmarc.b.example.org": DOWN}, "x@b.example.org", "pass").result \
        == "pass"


def test_time_limit_covers_all_lookups():
    now = [0.0]

    def slow(name, timeout):
        now[0] += 3
        return Zone(REJECT)(name, timeout)

    res = dmarc.evaluate(message("a@a.b.c.d.example.org"), "none", timeout=10, resolve=slow, clock=lambda: now[0])
    assert res.result == "temperror" and now[0] <= 12


def test_without_spf_only_a_signature_can_tell():
    assert run(message(), REJECT, spf=None).result == "not_checked"
    assert run(signed(message(), "example.org"), with_key("example.org"), spf=None).result == "pass"
    assert run(message(), {}, spf=None).result == "none"


def test_real_resolver_maps_errors(monkeypatch):
    import dns.resolver

    def raising(exc):
        def resolve(*_a, **_k):
            raise exc
        return resolve

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", raising(dns.resolver.NXDOMAIN()))
    assert real_dns_txt("x.example", 1) is None
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", raising(dns.resolver.NoNameservers()))
    with pytest.raises(dmarc.DnsTrouble):
        real_dns_txt("x.example", 1)


@pytest.mark.parametrize("selector", ["x" * 64, "a..b", "", "a\\", "y." * 130 + "z"])
def test_a_selector_that_cannot_exist_is_not_dns_trouble(selector, monkeypatch):
    """Otherwise one header turns fail_reject into temperror."""
    import dns.resolver

    def nxdomain(*_a, **_k):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", nxdomain)

    def resolve(name, timeout):
        return Zone(REJECT)(name, timeout) if name.startswith("_dmarc") else real_dns_txt(name, timeout)

    head = f"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s={selector}; h=from; bh=AAAA; b=AAAA\r\n".encode()
    assert run(head + message(), resolve).result == "fail_reject"


# --- what the sender controls ---------------------------------------------------------------------------------
@pytest.mark.parametrize("sender", [
    "bank.example!x.evil.example",  # Postfix makes x.evil.example@bank.example of it after the SPF check
    "x@evil.example@example.org", "x%evil.example", '"a@evil.example"@example.org',
])
def test_spf_counts_only_for_the_domain_that_was_checked(sender):
    table = {**REJECT, "_dmarc.bank.example": b"v=DMARC1; p=reject"}
    assert run(message("a@bank.example"), table, sender, "pass").result == "fail_reject"
    assert run(message(), table, sender, "pass").result == "fail_reject"


def test_only_our_own_received_spf_is_believed():
    line = b"Received-SPF: pass (x) client-ip=192.0.2.1; envelope-from=<a@example.org>; helo=x.example;\r\n"
    ours = b"Received: from x by gw\r\n"
    assert scanners.received_spf(line + ours + message()).startswith("pass")
    assert scanners.received_spf(ours + line + message()) is None
    cfg = checks.CheckConfig(antivirus=False, spam=False, spam_max_bytes=1, timeout=1, spf=True, spf_skip=(),
                             dmarc=True)
    for raw, result in ((line + ours + message(), "pass"), (ours + line + message(), "not_checked")):
        res = checks.run_checks(raw, "in", "192.0.2.1", cfg, checks.Services(dns_txt=Zone(REJECT)))
        assert next(r for r in res if r.source == "dmarc").result == result


def test_idn_by_the_current_standard():
    assert ascii_domain("straße.example") == "xn--strae-oqa.example"  # not strasse.example: another owner
    assert ascii_domain("ПОЧТА.рф") == "xn--80a1acny.xn--p1ai" and ascii_domain("ß" * 2000) is None


def test_an_unreadable_foreign_header_does_not_spoil_the_signature():
    raw = signed(message(), "example.org")
    for junk in (b"X-Foo : bar\r\n", b"X-Foo : bar\r\n folded\r\n", "Тема: x\r\n".encode(), b" lost line\r\n"):
        assert run(b"Received: x\r\n" + junk + raw, with_key("example.org")).result == "pass", junk
    # a badly written copy of a header that is signed: clients may show it, the signature does not know it
    twice = dkim.sign(message(), b"s1", b"example.org", PEM, include_headers=[b"from", b"subject", b"subject"]) + message()
    assert run(twice, with_key("example.org")).result == "pass"
    for junk in (b"Subject : FORGED\r\n", b"Subject\x0b: FORGED\r\n", b"SUBJECT\t: FORGED\r\n"):
        assert run(junk + twice, with_key("example.org")).result == "fail_reject", junk
    assert run(b"From : a@example.org\r\n" + raw.replace(b"From: a@example.org\r\n", b""),
               with_key("example.org")).result == "fail_reject"


def test_text_added_after_the_signed_length_does_not_count():
    raw = signed(message(), "example.org", length=True)
    assert b"l=" in raw and run(raw, with_key("example.org")).result == "pass"
    res = run(raw + b"added\r\n", with_key("example.org"))
    assert res.result == "fail_reject" and "whole body" in res.detail


def test_ed25519_signature():
    import nacl.signing

    key = nacl.signing.SigningKey(b"k" * 32)
    raw = message()
    raw = dkim.sign(raw, b"s1", b"example.org", base64.b64encode(bytes(key)), include_headers=[b"from"],
                    signature_algorithm=b"ed25519-sha256") + raw
    txt = b"v=DKIM1; k=ed25519; p=" + base64.b64encode(bytes(key.verify_key))
    assert run(raw, {**REJECT, "s1._domainkey.example.org": txt}).result == "pass"
    assert run(raw.replace(b"hello", b"other"), {**REJECT, "s1._domainkey.example.org": txt}).result == "fail_reject"


def _rsa_txt(bits, exponent):
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

    pub = RSAPublicNumbers(exponent, (1 << (bits - 1)) | 1).public_key()
    return b"p=" + base64.b64encode(pub.public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))


def test_expensive_keys_are_refused():
    assert dkim_check._usable(KEY_TXT) and dkim_check._usable(_rsa_txt(4096, 65537))
    assert not dkim_check._usable(_rsa_txt(8192, 65537))
    assert not dkim_check._usable(_rsa_txt(3072, (1 << 40) | 1))
    assert dkim_check._usable(b"rubbish")  # dkimpy says no itself


def test_time_does_not_grow_with_the_square_of_the_input():
    import time

    raw = signed(message(), "example.org", canonicalize=(b"relaxed", b"relaxed"))
    own = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=s1; bh=AAAA; "
    slow = [
        raw + b" " * 2_000_000 + b"x\r\n",
        (own + "h=from; b=" + " " * 90_000 + "AAAA\r\n").encode() + message(),
        (own + "h=from; b=" + " \t" * 3_500 + "!\r\n").encode() + message(),
        (own + "h=" + "from:" * 1_500 + "x; b=AAAA\r\n").encode() + message(),
        message("a@example.org" + "\u00a0" * 19_000 + "(x)"),
        (own + "h=" + "z:" * 1_900 + "from; b=AAAA\r\n").encode() + b"z:\r\n" * 80_000 + message(),
        (own + "h=" + "z:" * 90 + "from; b=AAAA\r\n").encode() + b"z:\r\n" * 200_000 + message(),
        (own.replace("relaxed/relaxed", "simple/simple") + "h=from; b=AAAA\r\n").encode() * 5 + message()
        + b"\r\n" * 3_000_000,
    ]
    for i, m in enumerate(slow):
        start = time.process_time()  # a loaded machine must not fail it
        res = run(m, with_key("example.org"))
        assert time.process_time() - start < 5, (i, res)  # quadratic: minutes to hours


def test_body_preparation_gives_the_same_bytes_as_dkimpy():
    import re

    for body in (b"", b"a", b"a \t", b"a \t\r\n", b" \r\n\t\r\nb  c \r\n \n \r\n", b"x\r\n  y \t"):
        assert dkim.canonicalization.strip_trailing_whitespace(body) == re.sub(b"[\t ]+\r\n", b"\r\n", body)
    for body, out in ((b"", b"\r\n"), (b"\r\n", b"\r\n"), (b"\r\n\r\n", b"\r\n"), (b"a", b"a\r\n"),
                      (b"a\r\n", b"a\r\n"), (b"a\r\n\r\n\r\n", b"a\r\n"), (b"a\n", b"a\n\r\n"),
                      (b"a\n\n\r\n\r\n", b"a\n\n\r\n"), (b"a\r", b"a\r\r\n"), (b"a\r\r\n", b"a\r\r\n")):
        assert dkim.canonicalization.strip_trailing_lines(body) == out, body


def test_the_time_limit_also_ends_the_work_on_signatures():
    now = [0.0]

    def resolve(name, timeout):
        if "_domainkey" in name:
            now[0] += 11  # the time went by in the first signature
        return Zone(REJECT)(name, timeout)

    own = b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=n%d; h=from; bh=AAAA; b=AAAA\r\n"
    res = dmarc.evaluate(own % 1 + own % 2 + message(), "none", resolve=resolve, clock=lambda: now[0])
    assert res.result == "fail_reject" and "more DKIM signatures not checked" in res.detail


def test_the_filter_alarm_is_not_swallowed():
    """The alarm comes once: caught on the way, the message would go on without any time limit."""
    raw = signed(message(), "example.org")
    alarm = watchdog.FilterTimeout("x")
    assert not isinstance(alarm, Exception)  # dnspython and dkimpy catch Exception

    def ring(name, timeout):
        if "_domainkey" in name:
            raise alarm
        return Zone(REJECT)(name, timeout)

    with pytest.raises(watchdog.FilterTimeout):
        run(raw, ring)
